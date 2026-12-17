package ddr

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"
)

func testPrime25519() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}

func feToBig(h fe) *big.Int {
	b := feToBytes(h)
	rev := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rev[31-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func bigToFe(v *big.Int) fe {
	p := testPrime25519()
	m := new(big.Int).Mod(v, p)
	var b [32]byte
	raw := m.Bytes()
	for i := 0; i < len(raw); i++ {
		b[i] = raw[len(raw)-1-i]
	}
	return feFromBytes255(b)
}

func TestCPace_FieldArithmeticMatchesBigIntOracle(t *testing.T) {
	p := testPrime25519()
	expP2 := new(big.Int).Sub(p, big.NewInt(2))
	expP12 := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)

	for i := 0; i < 120; i++ {
		var buf64 [64]byte
		if _, err := rand.Read(buf64[:]); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			for j := range buf64 {
				buf64[j] = 0xFF
			}
		}
		got64 := feFromBytes64(buf64)
		var rev64 [64]byte
		for j := 0; j < 64; j++ {
			rev64[63-j] = buf64[j]
		}
		want64 := new(big.Int).Mod(new(big.Int).SetBytes(rev64[:]), p)
		if feToBig(got64).Cmp(want64) != 0 {
			t.Fatalf("feFromBytes64 mismatch on iter %d: got %s want %s", i, feToBig(got64), want64)
		}

		var aB, bB [32]byte
		rand.Read(aB[:])
		rand.Read(bB[:])
		aBig := new(big.Int).Mod(feToBig(feFromBytes255(aB)), p)
		bBig := new(big.Int).Mod(feToBig(feFromBytes255(bB)), p)
		a := bigToFe(aBig)
		b := bigToFe(bBig)

		if got := feToBig(feAdd(a, b)); got.Cmp(new(big.Int).Mod(new(big.Int).Add(aBig, bBig), p)) != 0 {
			t.Fatalf("feAdd mismatch iter %d", i)
		}
		if got := feToBig(feSub(a, b)); got.Cmp(new(big.Int).Mod(new(big.Int).Sub(aBig, bBig), p)) != 0 {
			t.Fatalf("feSub mismatch iter %d", i)
		}
		if got := feToBig(feMul(a, b)); got.Cmp(new(big.Int).Mod(new(big.Int).Mul(aBig, bBig), p)) != 0 {
			t.Fatalf("feMul mismatch iter %d", i)
		}
		if aBig.Sign() != 0 {
			invGot := feToBig(feInvert(a))
			invWant := new(big.Int).Exp(aBig, expP2, p)
			if invGot.Cmp(invWant) != 0 {
				t.Fatalf("feInvert mismatch iter %d", i)
			}
		}
		legGot := feToBig(feLegendre(a))
		legWant := new(big.Int).Exp(aBig, expP12, p)
		if legGot.Cmp(legWant) != 0 {
			t.Fatalf("feLegendre mismatch iter %d", i)
		}
	}
}

func TestCPace_Elligator2OnCurveAndKeyAgreement(t *testing.T) {
	p := testPrime25519()
	expP12 := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	A := big.NewInt(486662)

	var sid [16]byte
	rand.Read(sid[:])
	prs := []byte("master-prk-32-bytes-cpace-test-v1")

	genA, err := CPaceGenerator(prs, sid[:], []byte("ctx-1"))
	if err != nil {
		t.Fatalf("CPaceGenerator failed: %v", err)
	}
	genA2, err := CPaceGenerator(prs, sid[:], []byte("ctx-1"))
	if err != nil || genA != genA2 {
		t.Fatalf("CPaceGenerator not deterministic: %v", err)
	}
	genWrong, err := CPaceGenerator([]byte("wrong-prk-32-bytes-cpace-test-v1"), sid[:], []byte("ctx-1"))
	if err != nil || genWrong == genA {
		t.Fatal("CPaceGenerator must produce distinct generators for distinct passwords")
	}

	// Xác thực mọi G sinh ra đều nằm trên đường cong chính Curve25519 (u^3 + A*u^2 + u là số chính phương mod p)
	for i := 0; i < 40; i++ {
		var rSid [16]byte
		rand.Read(rSid[:])
		g, err := CPaceGenerator(prs, rSid[:], nil)
		if err != nil {
			t.Fatalf("CPaceGenerator(%d): %v", i, err)
		}
		u := feToBig(feFromBytes255(g))
		u2 := new(big.Int).Mul(u, u)
		u2.Mod(u2, p)
		rhs := new(big.Int).Mul(A, u2)
		rhs.Add(rhs, u)
		rhs.Add(rhs, new(big.Int).Mul(u2, u))
		rhs.Mod(rhs, p)
		leg := new(big.Int).Exp(rhs, expP12, p)
		if leg.Cmp(big.NewInt(1)) != 0 {
			t.Fatalf("generated Curve25519 u=%s is NOT on main curve (leg=%s)", u, leg)
		}
	}

	// Kiểm chứng trao đổi khóa CPace đối xứng + từ chối low-order point
	xs, err := GenerateCPaceScalar()
	if err != nil {
		t.Fatal(err)
	}
	defer ZeroizeMemory(xs)
	yr, err := GenerateCPaceScalar()
	if err != nil {
		t.Fatal(err)
	}
	defer ZeroizeMemory(yr)

	ya, err := CPaceScalarMult(xs, genA[:])
	if err != nil {
		t.Fatalf("Ya failed: %v", err)
	}
	yb, err := CPaceScalarMult(yr, genA[:])
	if err != nil {
		t.Fatalf("Yb failed: %v", err)
	}
	isSender, err := CPaceScalarMult(xs, yb)
	if err != nil {
		t.Fatalf("IS sender failed: %v", err)
	}
	isRecv, err := CPaceScalarMult(yr, ya)
	if err != nil {
		t.Fatalf("IS recv failed: %v", err)
	}
	if !bytes.Equal(isSender, isRecv) {
		t.Fatal("CPace shared secret mismatch between initiator and responder")
	}

	// Sai mật khẩu -> generator khác -> bí mật IS khác hoàn toàn
	ybWrong, err := CPaceScalarMult(yr, genWrong[:])
	if err != nil {
		t.Fatal(err)
	}
	isMismatch, err := CPaceScalarMult(xs, ybWrong)
	if err == nil && bytes.Equal(isMismatch, isSender) {
		t.Fatal("CPace must yield independent shared secrets for mismatched passphrases")
	}

	// Từ chối điểm bậc nhỏ Curve25519 (0 và 1)
	var zero32 [32]byte
	one32 := zero32
	one32[0] = 1
	if _, err := CPaceScalarMult(xs, zero32[:]); err == nil {
		t.Fatal("expected rejection of all-zero X25519 point")
	}
	if _, err := CPaceScalarMult(xs, one32[:]); err == nil {
		t.Fatal("expected rejection of small-order point u=1")
	}

	// Kiểm chứng KDF xác nhận khóa CPace không trùng khóa phiên
	var ya32, yb32 [32]byte
	copy(ya32[:], ya)
	copy(yb32[:], yb)
	readyK, err := DeriveCPaceReadyConfirmKey(isSender, genA, sid, ya32, yb32)
	if err != nil {
		t.Fatal(err)
	}
	encC, fecC, err := DeriveCPaceClassicSessionKeys(isSender, genA, sid, ya32, yb32)
	if err != nil || bytes.Equal(readyK, encC) || bytes.Equal(encC, fecC) {
		t.Fatalf("CPace classic keys failed/aliased: err=%v", err)
	}
	pqSec := make([]byte, 32)
	rand.Read(pqSec)
	encPQ, fecPQ, confS, err := DeriveCPaceHybridPQSessionKeys(isSender, pqSec, genA, sid, ya32, yb32, []byte("ek"), []byte("ct"))
	if err != nil || bytes.Equal(encPQ, fecPQ) || bytes.Equal(encPQ, confS) {
		t.Fatalf("CPace hybrid PQ keys failed/aliased: err=%v", err)
	}
}

func TestDNSQuery_RFC8467_EDNS0PaddingBlock128(t *testing.T) {
	lengths := make(map[int]bool)
	for _, label := range []string{"a1b2c3d4e5", "longer0123456789abcdef01", "x"} {
		wire, _, err := buildTXTQuery(label + ".ddr.croc.network")
		if err != nil {
			t.Fatalf("buildTXTQuery(%s): %v", label, err)
		}
		if len(wire)%128 != 0 {
			t.Fatalf("expected RFC 8467 128-byte padded DNS query, got len=%d", len(wire))
		}
		lengths[len(wire)] = true
	}
	if len(lengths) != 1 {
		t.Fatalf("expected uniform 128B padded wire query length across short/medium labels, got %v", lengths)
	}
}

func TestCPace_Audit_Elligator2Zero_And_LowOrderPoints(t *testing.T) {
	// Zero input to Elligator2 maps to 2-torsion x2 = 0 (which CPaceGenerator explicitly skips)
	if z := mapToCurve25519Elligator2(feZero); feIsZero(z) != 1 {
		t.Fatalf("expected Elligator2(0) = 0 (2-torsion), got non-zero %v", z)
	}
	if _, err := CPaceGenerator(nil, []byte("sid"), nil); err == nil {
		t.Fatal("CPaceGenerator must reject empty prs")
	}
	xs, err := GenerateCPaceScalar()
	if err != nil {
		t.Fatalf("GenerateCPaceScalar: %v", err)
	}
	// All small-order points on Curve25519 (order 1, 2, 4, 8)
	lowOrder := [][]byte{
		make([]byte, 32), // 0
		func() []byte { b := make([]byte, 32); b[0] = 1; return b }(),
		func() []byte {
			// Order 8 point (canonical little-endian Curve25519)
			return []byte{
				0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
				0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
				0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
				0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
			}
		}(),
	}
	for i, pt := range lowOrder {
		if _, err := CPaceScalarMult(xs, pt); err == nil {
			t.Fatalf("expected small-subgroup point #%d to be rejected", i)
		}
	}
}
