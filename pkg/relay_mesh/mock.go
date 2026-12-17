package relay_mesh

import (
	"context"
	"errors"
	"sync"
	"time"
)

// MockTransport simulates network conditions for testing relay mesh behavior.
type MockTransport struct {
	mu           sync.Mutex
	latencies    map[string]time.Duration
	failFlags    map[string]bool
	messageCount map[string]int
}

func NewMockTransport() *MockTransport {
	return &MockTransport{
		latencies:    make(map[string]time.Duration),
		failFlags:    make(map[string]bool),
		messageCount: make(map[string]int),
	}
}

func (m *MockTransport) SetRelay(addr string, latency time.Duration, fails bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.latencies[addr] = latency
	m.failFlags[addr] = fails
}

func (m *MockTransport) Ping(ctx context.Context, address string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failFlags[address] {
		return 0, errors.New("network connection timed out")
	}
	lat, ok := m.latencies[address]
	if !ok {
		lat = 10 * time.Millisecond
	}
	return lat, nil
}

func (m *MockTransport) SendMessage(ctx context.Context, address string, payload []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failFlags[address] {
		return errors.New("transmission failed to relay")
	}
	m.messageCount[address]++
	return nil
}
