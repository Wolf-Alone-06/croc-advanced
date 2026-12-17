package ddr

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

func writeDNSName(buf *bytes.Buffer, fqdn string) error {
	trimmed := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if trimmed == "" {
		buf.WriteByte(0x00)
		return nil
	}
	wireLen := 1 // 1 byte 0x00 root label ở cuối
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("nhan ten mien dns khong hop le: %q", label)
		}
		wireLen += 1 + len(label)
		if wireLen > 255 {
			return fmt.Errorf("ten mien dns vuot gioi han 255 byte RFC 1035: %q", fqdn)
		}
	}
	for _, label := range labels {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
	return nil
}

// buildDynamicUpdatePacket dựng bản tin RFC 2136 UPDATE (thêm hoặc xóa RRset TXT) kèm EDNS0 OPT và tùy chọn TSIG.
func (d *DNSTXTProvider) buildDynamicUpdatePacket(fqdn string, records []string, ttlSec uint32, isDelete bool) ([]byte, [2]byte, error) {
	var txID [2]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, fmt.Errorf("sinh tx id that bai: %w", err)
	}

	upCount := len(records)
	if isDelete {
		upCount = 1
	}

	var pkt bytes.Buffer
	pkt.Write(txID[:])
	pkt.Write([]byte{0x28, 0x00}) // Flags: OpCode=5 (Update), RCODE=0
	pkt.Write([]byte{0x00, 0x01}) // ZOCOUNT = 1
	pkt.Write([]byte{0x00, 0x00}) // PRCOUNT = 0
	var uc [2]byte
	binary.BigEndian.PutUint16(uc[:], uint16(upCount))
	pkt.Write(uc[:])              // UPCOUNT
	pkt.Write([]byte{0x00, 0x01}) // ADCOUNT = 1 (EDNS0 OPT RR)

	// Zone Section: BaseDomain, Type=SOA (0x0006), Class=IN (0x0001)
	if err := writeDNSName(&pkt, d.BaseDomain); err != nil {
		return nil, txID, err
	}
	pkt.Write([]byte{0x00, 0x06, 0x00, 0x01})

	// Update Section
	if isDelete {
		if err := writeDNSName(&pkt, fqdn); err != nil {
			return nil, txID, err
		}
		pkt.Write([]byte{0x00, 0x10})             // TYPE = TXT (16)
		pkt.Write([]byte{0x00, 0xFF})             // CLASS = ANY (255) -> RFC 2136 Delete an RRset
		pkt.Write([]byte{0x00, 0x00, 0x00, 0x00}) // TTL = 0
		pkt.Write([]byte{0x00, 0x00})             // RDLENGTH = 0
	} else {
		for _, rec := range records {
			if err := writeDNSName(&pkt, fqdn); err != nil {
				return nil, txID, err
			}
			pkt.Write([]byte{0x00, 0x10}) // TYPE = TXT (16)
			pkt.Write([]byte{0x00, 0x01}) // CLASS = IN (1)
			var ttlBytes [4]byte
			binary.BigEndian.PutUint32(ttlBytes[:], ttlSec)
			pkt.Write(ttlBytes[:])

			recBytes := []byte(rec)
			rdLen := uint16(1 + len(recBytes))
			var rdLenBytes [2]byte
			binary.BigEndian.PutUint16(rdLenBytes[:], rdLen)
			pkt.Write(rdLenBytes[:])
			pkt.WriteByte(byte(len(recBytes)))
			pkt.Write(recBytes)
		}
	}

	// Additional Section: RFC 6891 EDNS0 OPT RR (Payload size 4096 bytes)
	pkt.WriteByte(0x00)
	pkt.Write([]byte{0x00, 0x29}) // TYPE = OPT (41)
	pkt.Write([]byte{0x10, 0x00}) // UDP payload size = 4096
	pkt.Write([]byte{0x00, 0x00, 0x00, 0x00})
	pkt.Write([]byte{0x00, 0x00})

	msg := pkt.Bytes()
	d.mu.RLock()
	tsigName := d.TSIGKeyName
	var tsigSecret []byte
	if len(d.TSIGSecret) > 0 {
		tsigSecret = append([]byte(nil), d.TSIGSecret...)
	}
	d.mu.RUnlock()
	if tsigName != "" && len(tsigSecret) > 0 {
		defer ZeroizeMemory(tsigSecret)
		signedMsg, err := appendTSIG(msg, tsigName, tsigSecret, time.Now())
		if err != nil {
			return nil, txID, fmt.Errorf("ky tsig that bai: %w", err)
		}
		msg = signedMsg
	}

	return msg, txID, nil
}

// buildTSIGRR tạo bản ghi TSIG RR (RFC 8945 HMAC-SHA256) với Fudge mặc định 300s.
func buildTSIGRR(msg []byte, reqMAC []byte, keyName string, secret []byte, signTime time.Time) ([]byte, error) {
	return buildTSIGRRWithFudge(msg, reqMAC, keyName, secret, signTime, defaultTSIGFudge)
}

// buildTSIGRRWithFudge tạo bản ghi TSIG RR (RFC 8945 HMAC-SHA256) cho phép chỉ định tham số fudge (giây).
func buildTSIGRRWithFudge(msg []byte, reqMAC []byte, keyName string, secret []byte, signTime time.Time, fudge uint16) ([]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("goi tin dns qua ngan de ky tsig")
	}
	canonicalKey := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(keyName), "."))
	if canonicalKey == "" {
		return nil, errors.New("ten khoa tsig khong duoc de trong")
	}

	var timeSigned [6]byte
	unixSec := uint64(signTime.Unix())
	timeSigned[0] = byte(unixSec >> 40)
	timeSigned[1] = byte(unixSec >> 32)
	timeSigned[2] = byte(unixSec >> 24)
	timeSigned[3] = byte(unixSec >> 16)
	timeSigned[4] = byte(unixSec >> 8)
	timeSigned[5] = byte(unixSec)

	var fudgeBytes [2]byte
	binary.BigEndian.PutUint16(fudgeBytes[:], fudge)

	var tsigVars bytes.Buffer
	if err := writeDNSName(&tsigVars, canonicalKey); err != nil {
		return nil, err
	}
	tsigVars.Write([]byte{0x00, 0xFF})             // CLASS = ANY
	tsigVars.Write([]byte{0x00, 0x00, 0x00, 0x00}) // TTL = 0
	if err := writeDNSName(&tsigVars, "hmac-sha256."); err != nil {
		return nil, err
	}
	tsigVars.Write(timeSigned[:])
	tsigVars.Write(fudgeBytes[:])
	tsigVars.Write([]byte{0x00, 0x00}) // Error = 0
	tsigVars.Write([]byte{0x00, 0x00}) // Other Len = 0

	mac := hmac.New(sha256.New, secret)
	if len(reqMAC) > 0 {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reqMAC)))
		mac.Write(lenBuf[:])
		mac.Write(reqMAC)
	}
	mac.Write(msg)
	mac.Write(tsigVars.Bytes())
	digest := mac.Sum(nil)
	defer ZeroizeMemory(digest)

	var rdata bytes.Buffer
	if err := writeDNSName(&rdata, "hmac-sha256."); err != nil {
		return nil, err
	}
	rdata.Write(timeSigned[:])
	rdata.Write(fudgeBytes[:])
	rdata.Write([]byte{0x00, 0x20}) // MAC Size = 32 bytes
	rdata.Write(digest)             // MAC
	rdata.Write(msg[0:2])           // Original ID
	rdata.Write([]byte{0x00, 0x00}) // Error = 0
	rdata.Write([]byte{0x00, 0x00}) // Other Len = 0

	var rr bytes.Buffer
	if err := writeDNSName(&rr, canonicalKey); err != nil {
		return nil, err
	}
	rr.Write([]byte{0x00, 0xFA})             // TYPE = TSIG (250)
	rr.Write([]byte{0x00, 0xFF})             // CLASS = ANY (255)
	rr.Write([]byte{0x00, 0x00, 0x00, 0x00}) // TTL = 0
	var rdLen [2]byte
	binary.BigEndian.PutUint16(rdLen[:], uint16(rdata.Len()))
	rr.Write(rdLen[:])
	rr.Write(rdata.Bytes())

	out := make([]byte, len(msg)+rr.Len())
	copy(out, msg)
	arCount := binary.BigEndian.Uint16(out[10:12]) + 1
	binary.BigEndian.PutUint16(out[10:12], arCount)
	copy(out[len(msg):], rr.Bytes())
	return out, nil
}

// appendTSIG ký bản tin yêu cầu DNS theo RFC 8945 (HMAC-SHA256) và gắn TSIG RR vào Additional Section.
func appendTSIG(msg []byte, keyName string, secret []byte, signTime time.Time) ([]byte, error) {
	return buildTSIGRR(msg, nil, keyName, secret, signTime)
}

type parsedTSIG struct {
	rrStart    int
	keyName    string
	algName    string
	timeSigned uint64
	fudge      uint16
	mac        []byte
	origID     [2]byte
	errCode    uint16
}

func readDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	cur := off
	endOff := -1
	jumps := 0
	wireLen := 0
	for i := 0; i < 128; i++ {
		if cur >= len(msg) {
			return "", 0, errors.New("ten mien dns bi cat cut")
		}
		l := int(msg[cur])
		if l == 0 {
			wireLen++
			if wireLen > 255 {
				return "", 0, errors.New("ten mien dns vuot gioi han 255 byte (RFC 1035)")
			}
			if endOff < 0 {
				endOff = cur + 1
			}
			return strings.ToLower(strings.Join(labels, ".") + "."), endOff, nil
		}
		if (l & 0xC0) == 0xC0 {
			if cur+2 > len(msg) {
				return "", 0, errors.New("con tro nen dns bi cat cut")
			}
			if endOff < 0 {
				endOff = cur + 2
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", 0, errors.New("con tro nen dns vuot bien")
			}
			cur = ptr
			jumps++
			if jumps > 10 {
				return "", 0, errors.New("vong lap con tro nen dns")
			}
			continue
		}
		if (l&0xC0) != 0 || l > 63 || cur+1+l > len(msg) {
			return "", 0, errors.New("nhan ten mien dns khong hop le")
		}
		wireLen += 1 + l
		if wireLen+1 > 255 {
			return "", 0, errors.New("ten mien dns vuot gioi han 255 byte (RFC 1035)")
		}
		labels = append(labels, string(msg[cur+1:cur+1+l]))
		cur += 1 + l
	}
	return "", 0, errors.New("ten mien dns vuot gioi han")
}

func parseLastTSIGRR(pkt []byte) (parsedTSIG, error) {
	var out parsedTSIG
	if len(pkt) < 12 {
		return out, errors.New("goi dns qua ngan")
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))
	if ar == 0 {
		return out, errors.New("goi tin khong chua ban ghi additional/tsig")
	}

	off := 12
	for i := 0; i < qd; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return out, errors.New("question dns loi khi doc tsig")
		}
		off = next + 4
	}
	nonTSIG := an + ns + ar - 1
	for i := 0; i < nonTSIG; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil || next+10 > len(pkt) {
			return out, errors.New("rr dns loi khi doc tsig")
		}
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		if next+10+rdLen > len(pkt) {
			return out, errors.New("rdata dns bi cat cut khi doc tsig")
		}
		off = next + 10 + rdLen
	}

	out.rrStart = off
	keyName, next, err := readDNSName(pkt, off)
	if err != nil || next+10 > len(pkt) {
		return out, errors.New("doc ten khoa tsig that bai")
	}
	rtype := binary.BigEndian.Uint16(pkt[next : next+2])
	rclass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
	rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
	if rtype != 250 || rclass != 255 {
		return out, fmt.Errorf("rr cuoi cung khong phai tsig (type=%d class=%d)", rtype, rclass)
	}
	rdataOff := next + 10
	if rdataOff+rdLen != len(pkt) {
		return out, errors.New("kich thuoc rdata tsig khong khop cuoi goi")
	}

	algName, pos, err := readDNSName(pkt, rdataOff)
	if err != nil || pos+16 > len(pkt) {
		return out, errors.New("doc algName trong tsig rdata that bai")
	}
	var tsBytes [8]byte
	copy(tsBytes[2:], pkt[pos:pos+6])
	out.keyName = keyName
	out.algName = algName
	out.timeSigned = binary.BigEndian.Uint64(tsBytes[:])
	out.fudge = binary.BigEndian.Uint16(pkt[pos+6 : pos+8])
	macSize := int(binary.BigEndian.Uint16(pkt[pos+8 : pos+10]))
	pos += 10
	if pos+macSize+6 > len(pkt) {
		return out, errors.New("tsig mac vuot bien rdata")
	}
	out.mac = pkt[pos : pos+macSize]
	pos += macSize
	copy(out.origID[:], pkt[pos:pos+2])
	out.errCode = binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
	return out, nil
}

func appendResponseTSIGWithFudge(resp, reqPkt []byte, keyName string, secret []byte, signTime time.Time, fudge uint16) ([]byte, error) {
	reqTSIG, err := parseLastTSIGRR(reqPkt)
	if err != nil {
		return nil, fmt.Errorf("khong rut duoc req mac tsig: %w", err)
	}
	return buildTSIGRRWithFudge(resp, reqTSIG.mac, keyName, secret, signTime, fudge)
}

func verifyResponseTSIG(resp, reqPkt []byte, expectedKeyName string, secret []byte, now time.Time) error {
	reqTSIG, err := parseLastTSIGRR(reqPkt)
	if err != nil {
		return fmt.Errorf("loi request tsig: %w", err)
	}
	respTSIG, err := parseLastTSIGRR(resp)
	if err != nil {
		return fmt.Errorf("phan hoi thieu tsig hop le: %w", err)
	}
	if respTSIG.errCode != 0 {
		return fmt.Errorf("tsig error code=%d", respTSIG.errCode)
	}
	if respTSIG.fudge > maxTSIGFudge {
		return fmt.Errorf("tsig fudge %ds vuot qua nguong an toan %ds", respTSIG.fudge, maxTSIGFudge)
	}
	if respTSIG.origID != [2]byte{reqPkt[0], reqPkt[1]} {
		return errors.New("tsig orig_id khong khop request txid")
	}
	canonicalExpected := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedKeyName), ".")) + "."
	if respTSIG.keyName != canonicalExpected || respTSIG.algName != "hmac-sha256." {
		return errors.New("tsig key_name hoac algorithm khong khop")
	}
	nowSec := now.Unix()
	signedSec := int64(respTSIG.timeSigned)
	diff := nowSec - signedSec
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(respTSIG.fudge) {
		return fmt.Errorf("tsig timeSigned lech %ds vuot fudge %ds", diff, respTSIG.fudge)
	}

	respUnsigned := make([]byte, respTSIG.rrStart)
	copy(respUnsigned, resp[:respTSIG.rrStart])
	arCount := binary.BigEndian.Uint16(respUnsigned[10:12])
	binary.BigEndian.PutUint16(respUnsigned[10:12], arCount-1)

	// Đọc fudge từ TSIG RR phản hồi thay vì ép cứng 300s khi tái tạo chữ ký xác thực
	reSigned, err := buildTSIGRRWithFudge(respUnsigned, reqTSIG.mac, expectedKeyName, secret, time.Unix(signedSec, 0), respTSIG.fudge)
	if err != nil {
		return err
	}
	expectedTSIG, err := parseLastTSIGRR(reSigned)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(respTSIG.mac, expectedTSIG.mac) != 1 {
		return errors.New("chu ky hmac tsig phan hoi dns update khong khop")
	}
	return nil
}

func buildTXTQuery(fqdn string) ([]byte, [2]byte, error) {
	var txID [2]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}

	var pkt bytes.Buffer
	pkt.Write(txID[:])
	pkt.Write([]byte{0x01, 0x00}) // Standard Query, RD=1
	pkt.Write([]byte{0x00, 0x01}) // QDCOUNT=1
	pkt.Write([]byte{0x00, 0x00}) // ANCOUNT=0
	pkt.Write([]byte{0x00, 0x00}) // NSCOUNT=0
	pkt.Write([]byte{0x00, 0x01}) // ARCOUNT=1 (EDNS0 OPT)

	if err := writeDNSName(&pkt, fqdn); err != nil {
		return nil, txID, err
	}
	pkt.Write([]byte{0x00, 0x10}) // QTYPE=TXT
	pkt.Write([]byte{0x00, 0x01}) // QCLASS=IN

	pkt.WriteByte(0x00)
	pkt.Write([]byte{0x00, 0x29}) // OPT
	pkt.Write([]byte{0x10, 0x00}) // UDP payload 4096
	pkt.Write([]byte{0x00, 0x00, 0x00, 0x00})
	// RFC 8467 / E-DoH §5.1: Đệm truy vấn DNS DoH về bội số 128 byte bằng EDNS0 Padding (Option 0x000C)
	// để tránh rò rỉ độ dài FQDN mã hóa qua kích thước gói HTTP/2 POST /dns-query.
	const dohPadBlock = 128
	overhead := pkt.Len() + 2 + 4 // 2B OPT RDLEN + 4B (OptionCode 0x000C + OptionLen)
	padLen := (dohPadBlock - (overhead % dohPadBlock)) % dohPadBlock
	var rdLenBuf [2]byte
	binary.BigEndian.PutUint16(rdLenBuf[:], uint16(4+padLen))
	pkt.Write(rdLenBuf[:])
	pkt.Write([]byte{0x00, 0x0C}) // Option-Code = Padding (12 / 0x000C, RFC 7830)
	var padLenBuf [2]byte
	binary.BigEndian.PutUint16(padLenBuf[:], uint16(padLen))
	pkt.Write(padLenBuf[:])
	if padLen > 0 {
		pkt.Write(make([]byte, padLen))
	}

	return pkt.Bytes(), txID, nil
}

func skipDNSName(msg []byte, off int) (int, error) {
	wireLen := 0
	for i := 0; i < 128; i++ {
		if off >= len(msg) {
			return 0, errors.New("ten mien dns bi cat cut")
		}
		l := int(msg[off])
		if l == 0 {
			wireLen++
			if wireLen > 255 {
				return 0, errors.New("ten mien dns vuot gioi han 255 byte (RFC 1035)")
			}
			return off + 1, nil
		}
		if (l & 0xC0) == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("con tro nen dns bi cat cut")
			}
			return off + 2, nil
		}
		if (l&0xC0) != 0 || l > 63 || off+1+l > len(msg) {
			return 0, errors.New("nhan ten mien dns khong hop le")
		}
		wireLen += 1 + l
		if wireLen+1 > 255 {
			return 0, errors.New("ten mien dns vuot gioi han 255 byte (RFC 1035)")
		}
		off += 1 + l
	}
	return 0, errors.New("ten mien dns vuot qua gioi han nhan")
}

func canonicalDNSName(name string) string {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if trimmed == "" {
		return "."
	}
	return trimmed + "."
}

func parseTXTRecordsForFQDN(resp []byte, expectedTxID [2]byte, expectedFQDN string) ([]string, error) {
	if len(resp) < 12 {
		return nil, errors.New("phan hoi doh/dns nho hon 12 bytes")
	}
	if resp[0] != expectedTxID[0] || resp[1] != expectedTxID[1] {
		return nil, errors.New("transaction id trong phan hoi dns khong khop")
	}
	if (resp[2] & 0x80) == 0 {
		return nil, errors.New("goi tin dns khong mang co QR=1 (khong phai response)")
	}
	if (resp[2] & 0x02) != 0 {
		return nil, errors.New("phan hoi dns bi cat cut TC=1")
	}
	rcode := resp[3] & 0x0f
	if rcode != 0 {
		return nil, fmt.Errorf("dns tra ve ma loi rcode=%d", rcode)
	}

	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))

	expectedCanon := ""
	if strings.TrimSpace(expectedFQDN) != "" {
		expectedCanon = canonicalDNSName(expectedFQDN)
		if qdCount == 0 {
			return nil, errors.New("phan hoi dns thieu question section de doi chieu qname")
		}
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		qname, nextOff, err := readDNSName(resp, off)
		if err != nil {
			return nil, err
		}
		if nextOff+4 > len(resp) {
			return nil, errors.New("phan hoi dns question bi cat cut")
		}
		qtype := binary.BigEndian.Uint16(resp[nextOff : nextOff+2])
		qclass := binary.BigEndian.Uint16(resp[nextOff+2 : nextOff+4])
		if i == 0 {
			if expectedCanon != "" {
				if qname != expectedCanon {
					return nil, fmt.Errorf("question qname %q khong khop fqdn truy van %q", qname, expectedCanon)
				}
				if qtype != 16 || qclass != 1 {
					return nil, fmt.Errorf("question qtype/qclass khong hop le (%d/%d)", qtype, qclass)
				}
			} else {
				expectedCanon = qname
			}
		}
		off = nextOff + 4
	}

	var records []string
	for i := 0; i < anCount; i++ {
		aname, nextOff, err := readDNSName(resp, off)
		if err != nil {
			return nil, err
		}
		if nextOff+10 > len(resp) {
			return nil, errors.New("phan hoi dns answer header bi cat cut")
		}
		rtype := binary.BigEndian.Uint16(resp[nextOff : nextOff+2])
		rclass := binary.BigEndian.Uint16(resp[nextOff+2 : nextOff+4])
		rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
		rdataStart := nextOff + 10
		if rdataStart+rdLen > len(resp) {
			return nil, errors.New("phan hoi dns rdata bi cat cut")
		}
		if rtype == 16 && rclass == 1 && (expectedCanon == "" || aname == expectedCanon) {
			var txtBuilder strings.Builder
			pos := rdataStart
			end := rdataStart + rdLen
			for pos < end {
				strLen := int(resp[pos])
				pos++
				if pos+strLen > end {
					return nil, errors.New("chuoi txt trong rdata bi tran bien")
				}
				txtBuilder.Write(resp[pos : pos+strLen])
				pos += strLen
			}
			records = append(records, txtBuilder.String())
		}
		off = rdataStart + rdLen
	}

	return records, nil
}
