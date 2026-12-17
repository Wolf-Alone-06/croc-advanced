package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"croc_advanced/pkg/ddr"
)

const (
	maxTicketWireBytes = 2048
	ticketPrefix       = "/ticket/"
)

type serverConfig struct {
	listenAddr string
	certFile   string
	keyFile    string
	authToken  string
	fetchToken string
	ttl        time.Duration
	maxTickets int
}

type ticketRecord struct {
	payload       []byte
	hasRevokeHash bool
	revokeHash    [32]byte
	expiresAt     time.Time
}

type ddrWorkerServer struct {
	mu         sync.RWMutex
	tickets    map[string]ticketRecord
	authToken  []byte
	fetchToken []byte
	ttl        time.Duration
	maxTickets int
}

func newDDRWorkerServer(cfg serverConfig) *ddrWorkerServer {
	ttl := cfg.ttl
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	maxTk := cfg.maxTickets
	if maxTk <= 0 {
		maxTk = 4096
	}
	return &ddrWorkerServer{
		tickets:    make(map[string]ticketRecord),
		authToken:  []byte(cfg.authToken),
		fetchToken: []byte(cfg.fetchToken),
		ttl:        ttl,
		maxTickets: maxTk,
	}
}

func (s *ddrWorkerServer) closeSecrets() {
	ddr.ZeroizeMemory(s.authToken)
	ddr.ZeroizeMemory(s.fetchToken)
	s.authToken = nil
	s.fetchToken = nil
}

func (s *ddrWorkerServer) startJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.pruneExpired(now)
			}
		}
	}()
}

func (s *ddrWorkerServer) pruneExpired(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(now)
}

func (s *ddrWorkerServer) pruneExpiredLocked(now time.Time) {
	for k, rec := range s.tickets {
		if now.After(rec.expiresAt) {
			ddr.ZeroizeMemory(rec.payload)
			delete(s.tickets, k)
		}
	}
}

func constantTimeTokenMatch(expected []byte, got string) bool {
	if len(expected) == 0 {
		return true
	}
	return subtle.ConstantTimeCompare(expected, []byte(got)) == 1
}

func (s *ddrWorkerServer) authorizeWrite(r *http.Request) bool {
	if len(s.authToken) == 0 {
		return true
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const bearer = "Bearer "
	if len(hdr) <= len(bearer) || !strings.EqualFold(hdr[:len(bearer)], bearer) {
		return false
	}
	return constantTimeTokenMatch(s.authToken, strings.TrimSpace(hdr[len(bearer):]))
}

func (s *ddrWorkerServer) authorizeFetch(r *http.Request) bool {
	if len(s.fetchToken) == 0 {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-DDR-Fetch-Auth"))
	return constantTimeTokenMatch(s.fetchToken, got)
}

func (s *ddrWorkerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if !strings.HasPrefix(r.URL.Path, ticketPrefix) {
		http.NotFound(w, r)
		return
	}
	subdomain := strings.TrimPrefix(r.URL.Path, ticketPrefix)
	if err := ddr.ValidateSubdomainLabel(subdomain); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodPut:
		s.handlePut(w, r, subdomain)
	case http.MethodGet:
		s.handleGet(w, r, subdomain)
	case http.MethodDelete:
		s.handleDelete(w, r, subdomain)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *ddrWorkerServer) handlePut(w http.ResponseWriter, r *http.Request, subdomain string) {
	if !s.authorizeWrite(r) {
		http.Error(w, "unauthorized", http.StatusForbidden)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxTicketWireBytes+1))
	if err != nil {
		ddr.ZeroizeMemory(body)
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	stored := false
	defer func() {
		if !stored {
			ddr.ZeroizeMemory(body)
		}
	}()
	if len(body) > maxTicketWireBytes {
		http.Error(w, "payload exceeds 2048 bytes", http.StatusRequestEntityTooLarge)
		return
	}

	var parsed ddr.EncryptedTicket
	if err := parsed.UnmarshalWire(body); err != nil {
		http.Error(w, fmt.Sprintf("invalid encrypted ticket wire format: %v", err), http.StatusBadRequest)
		return
	}

	var revokeHash [32]byte
	hasRevokeHash := false
	if hdrHash := strings.TrimSpace(r.Header.Get("X-DDR-Revoke-Hash")); hdrHash != "" {
		raw, err := hex.DecodeString(hdrHash)
		if err != nil || len(raw) != 32 {
			http.Error(w, "invalid X-DDR-Revoke-Hash", http.StatusBadRequest)
			return
		}
		copy(revokeHash[:], raw)
		hasRevokeHash = true
	}

	now := time.Now()
	s.mu.Lock()
	_, exists := s.tickets[subdomain]
	if !exists && len(s.tickets) >= s.maxTickets {
		s.pruneExpiredLocked(now)
	}
	if !exists && len(s.tickets) >= s.maxTickets {
		s.mu.Unlock()
		http.Error(w, "ticket store capacity reached", http.StatusTooManyRequests)
		return
	}
	if prev, ok := s.tickets[subdomain]; ok {
		ddr.ZeroizeMemory(prev.payload)
	}
	s.tickets[subdomain] = ticketRecord{
		payload:       body,
		hasRevokeHash: hasRevokeHash,
		revokeHash:    revokeHash,
		expiresAt:     now.Add(s.ttl),
	}
	stored = true
	s.mu.Unlock()

	w.WriteHeader(http.StatusCreated)
}

func (s *ddrWorkerServer) handleGet(w http.ResponseWriter, r *http.Request, subdomain string) {
	if !s.authorizeFetch(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	now := time.Now()
	s.mu.Lock()
	rec, ok := s.tickets[subdomain]
	if ok && now.After(rec.expiresAt) {
		ddr.ZeroizeMemory(rec.payload)
		delete(s.tickets, subdomain)
		ok = false
	}
	var payloadCopy []byte
	if ok {
		payloadCopy = append([]byte(nil), rec.payload...)
	}
	s.mu.Unlock()

	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payloadCopy)
}

func (s *ddrWorkerServer) handleDelete(w http.ResponseWriter, r *http.Request, subdomain string) {
	if !s.authorizeWrite(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	now := time.Now()
	s.mu.Lock()
	rec, ok := s.tickets[subdomain]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if now.After(rec.expiresAt) {
		ddr.ZeroizeMemory(rec.payload)
		delete(s.tickets, subdomain)
		s.mu.Unlock()
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if rec.hasRevokeHash {
		tokHex := strings.TrimSpace(r.Header.Get("X-DDR-Revoke-Token"))
		tokRaw, err := hex.DecodeString(tokHex)
		if err != nil || len(tokRaw) == 0 {
			s.mu.Unlock()
			http.Error(w, "missing or invalid X-DDR-Revoke-Token", http.StatusForbidden)
			return
		}
		tokHash := sha256.Sum256(tokRaw)
		ddr.ZeroizeMemory(tokRaw)
		if subtle.ConstantTimeCompare(tokHash[:], rec.revokeHash[:]) != 1 {
			s.mu.Unlock()
			http.Error(w, "revoke capability mismatch", http.StatusForbidden)
			return
		}
	}
	ddr.ZeroizeMemory(rec.payload)
	delete(s.tickets, subdomain)
	s.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

func main() {
	var cfg serverConfig
	flag.StringVar(&cfg.listenAddr, "listen", ":8443", "TLS listen address")
	flag.StringVar(&cfg.certFile, "cert", "", "TLS server certificate PEM")
	flag.StringVar(&cfg.keyFile, "key", "", "TLS server private key PEM")
	flag.StringVar(&cfg.authToken, "auth-token", "", "Bearer token for PUT/DELETE (or CROC_WORKER_AUTH)")
	flag.StringVar(&cfg.fetchToken, "fetch-token", "", "X-DDR-Fetch-Auth token for GET (or CROC_WORKER_FETCH_AUTH)")
	flag.DurationVar(&cfg.ttl, "ttl", 60*time.Second, "Ticket TTL")
	flag.IntVar(&cfg.maxTickets, "max-tickets", 4096, "Maximum concurrent tickets stored in RAM")
	flag.Parse()

	if cfg.certFile == "" || cfg.keyFile == "" {
		log.Fatal("missing required --cert and --key")
	}
	if cfg.authToken == "" {
		cfg.authToken = os.Getenv("CROC_WORKER_AUTH")
	}
	if cfg.fetchToken == "" {
		cfg.fetchToken = os.Getenv("CROC_WORKER_FETCH_AUTH")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runServer(ctx, cfg, nil); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}

func runServer(ctx context.Context, cfg serverConfig, readyAddrCh chan<- string) error {
	ln, err := net.Listen("tcp", cfg.listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	if readyAddrCh != nil {
		select {
		case readyAddrCh <- ln.Addr().String():
		default:
		}
	}

	srv := newDDRWorkerServer(cfg)
	defer srv.closeSecrets()

	srv.startJanitor(ctx, 15*time.Second)

	httpSrv := &http.Server{
		Addr:    ln.Addr().String(),
		Handler: srv,
		TLSConfig: &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		<-ctx.Done()
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sCtx)
	}()

	log.Printf("[ddr_worker_server] listening on %s (TLS 1.3, ttl=%s, maxTickets=%d)", ln.Addr().String(), cfg.ttl, cfg.maxTickets)
	if err := httpSrv.ServeTLS(ln, cfg.certFile, cfg.keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
