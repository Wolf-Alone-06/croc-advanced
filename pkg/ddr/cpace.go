package ddr

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
)

// Hằng số trường nguyên tố GF(2^255 - 19) và đường cong Montgomery Curve25519 (A = 486662).
const (
	feMask51        uint64 = (1 << 51) - 1
	curve25519Const uint64 = 486662
)

// fe biểu diễn một phần tử thuộc GF(2^255 - 19) theo 5 limb radix-2^51 không dùng math/big (chống side-channel bin2bn #31).
type fe [5]uint64

var (
	feZero = fe{0, 0, 0, 0, 0}
	feOne  = fe{1, 0, 0, 0, 0}
	feA    = fe{curve25519Const, 0, 0, 0, 0}
	feTwo  = fe{2, 0, 0, 0, 0}
)

func feZeroize(h *fe) {
	for i := range h {
		h[i] = 0
	}
	runtime.KeepAlive(h)
}

func feCMove(dst, src *fe, choice uint64) {
	mask := -choice
	for i := 0; i < 5; i++ {
		dst[i] ^= mask & (dst[i] ^ src[i])
	}
}

func feCarry(h *fe) {
	for pass := 0; pass < 2; pass++ {
		c0 := h[0] >> 51
		h[0] &= feMask51
		h[1] += c0

		c1 := h[1] >> 51
		h[1] &= feMask51
		h[2] += c1

		c2 := h[2] >> 51
		h[2] &= feMask51
		h[3] += c2

		c3 := h[3] >> 51
		h[3] &= feMask51
		h[4] += c3

		c4 := h[4] >> 51
		h[4] &= feMask51
		h[0] += c4 * 19
	}
}

func feReduce(h *fe) {
	feCarry(h)
	// Kiểm tra h >= p <=> h + 19 >= 2^255 hoàn toàn constant-time.
	var t fe
	t[0] = h[0] + 19
	c := t[0] >> 51
	t[0] &= feMask51

	t[1] = h[1] + c
	c = t[1] >> 51
	t[1] &= feMask51

	t[2] = h[2] + c
	c = t[2] >> 51
	t[2] &= feMask51

	t[3] = h[3] + c
	c = t[3] >> 51
	t[3] &= feMask51

	t[4] = h[4] + c
	swap := t[4] >> 51
	t[4] &= feMask51

	feCMove(h, &t, swap)
	feZeroize(&t)
}

func feAdd(a, b fe) fe {
	var h fe
	for i := 0; i < 5; i++ {
		h[i] = a[i] + b[i]
	}
	feCarry(&h)
	return h
}

func feSub(a, b fe) fe {
	// Cộng 4*p để bảo đảm hiệu luôn dương trước khi rút gọn, tránh borrow nhánh.
	var bRed = b
	feReduce(&bRed)
	var h fe
	h[0] = (a[0] + (uint64(4) << 51) - 76) - bRed[0]
	h[1] = (a[1] + (uint64(4) << 51) - 4) - bRed[1]
	h[2] = (a[2] + (uint64(4) << 51) - 4) - bRed[2]
	h[3] = (a[3] + (uint64(4) << 51) - 4) - bRed[3]
	h[4] = (a[4] + (uint64(4) << 51) - 4) - bRed[4]
	feZeroize(&bRed)
	feCarry(&h)
	return h
}

func feNeg(a fe) fe {
	return feSub(feZero, a)
}

func feMul(a, b fe) fe {
	// Chuẩn hóa mỗi đầu vào về [0, p-1] trước khi nhân 128-bit bằng uint64 tách 32-bit/Mul64.
	feCarry(&a)
	feCarry(&b)

	b19 := [5]uint64{19 * b[0], 19 * b[1], 19 * b[2], 19 * b[3], 19 * b[4]}

	var tLo, tHi [5]uint64
	mulAcc := func(idx int, x, y uint64) {
		hi, lo := mul64(x, y)
		var c uint64
		tLo[idx], c = bits.Add64(tLo[idx], lo, 0)
		tHi[idx] += hi + c
	}

	mulAcc(0, a[0], b[0])
	mulAcc(0, a[1], b19[4])
	mulAcc(0, a[2], b19[3])
	mulAcc(0, a[3], b19[2])
	mulAcc(0, a[4], b19[1])

	mulAcc(1, a[0], b[1])
	mulAcc(1, a[1], b[0])
	mulAcc(1, a[2], b19[4])
	mulAcc(1, a[3], b19[3])
	mulAcc(1, a[4], b19[2])

	mulAcc(2, a[0], b[2])
	mulAcc(2, a[1], b[1])
	mulAcc(2, a[2], b[0])
	mulAcc(2, a[3], b19[4])
	mulAcc(2, a[4], b19[3])

	mulAcc(3, a[0], b[3])
	mulAcc(3, a[1], b[2])
	mulAcc(3, a[2], b[1])
	mulAcc(3, a[3], b[0])
	mulAcc(3, a[4], b19[4])

	mulAcc(4, a[0], b[4])
	mulAcc(4, a[1], b[3])
	mulAcc(4, a[2], b[2])
	mulAcc(4, a[3], b[1])
	mulAcc(4, a[4], b[0])

	var h fe
	var carry uint64
	addShift51 := func(k int) {
		lo := tLo[k] + carry
		hi := tHi[k]
		if lo < tLo[k] {
			hi++
		}
		h[k] = lo & feMask51
		carry = (lo >> 51) | (hi << 13)
	}
	for k := 0; k < 5; k++ {
		addShift51(k)
	}
	h[0] += carry * 19
	feCarry(&h)
	return h
}

func feSquare(a fe) fe {
	return feMul(a, a)
}

func feSqN(a fe, n int) fe {
	r := a
	for i := 0; i < n; i++ {
		r = feSquare(r)
	}
	return r
}

// fePow22501 trả về (z^(2^250 - 1), z^11, z^6) theo chuỗi cộng cố định không rẽ nhánh.
func fePow22501(z fe) (z2501, z11, z6 fe) {
	z2 := feSquare(z)       // z^2
	z4 := feSquare(z2)      // z^4
	z6 = feMul(z4, z2)      // z^6
	z8 := feSquare(z4)      // z^8
	z9 := feMul(z8, z)      // z^9
	z11 = feMul(z9, z2)     // z^11
	t16 := feSquare(z8)     // z^16
	z20 := feMul(t16, z4)   // z^20
	z31 := feMul(z20, z11)  // z^(2^5 - 1) = z^31
	t5 := feSqN(z31, 5)     // z^(2^10 - 2^5)
	z2_10 := feMul(t5, z31) // z^(2^10 - 1)
	t10 := feSqN(z2_10, 10)
	z2_20 := feMul(t10, z2_10) // z^(2^20 - 1)
	t20 := feSqN(z2_20, 20)
	z2_40 := feMul(t20, z2_20) // z^(2^40 - 1)
	t10b := feSqN(z2_40, 10)
	z2_50 := feMul(t10b, z2_10) // z^(2^50 - 1)
	t50 := feSqN(z2_50, 50)
	z2_100 := feMul(t50, z2_50) // z^(2^100 - 1)
	t100 := feSqN(z2_100, 100)
	z2_200 := feMul(t100, z2_100) // z^(2^200 - 1)
	t50b := feSqN(z2_200, 50)
	z2501 = feMul(t50b, z2_50) // z^(2^250 - 1)
	return z2501, z11, z6
}

// feInvert tính z^(p-2) mod p bằng Fermat nhỏ (p-2 = 2^255 - 21 = 32*(2^250-1) + 11).
func feInvert(z fe) fe {
	z2501, z11, _ := fePow22501(z)
	return feMul(feSqN(z2501, 5), z11)
}

// feLegendre tính z^((p-1)/2) mod p ((p-1)/2 = 2^254 - 10 = 16*(2^250-1) + 6).
func feLegendre(z fe) fe {
	z2501, _, z6 := fePow22501(z)
	return feMul(feSqN(z2501, 4), z6)
}

func feFromBytes255(b [32]byte) fe {
	var h fe
	h[0] = binary.LittleEndian.Uint64(b[0:8]) & feMask51
	h[1] = (binary.LittleEndian.Uint64(b[6:14]) >> 3) & feMask51
	h[2] = (binary.LittleEndian.Uint64(b[12:20]) >> 6) & feMask51
	h[3] = (binary.LittleEndian.Uint64(b[19:27]) >> 1) & feMask51
	h[4] = (binary.LittleEndian.Uint64(b[24:32]) >> 12) & feMask51
	return h
}

func feFromBytes64(in [64]byte) fe {
	var loB, midB [32]byte
	copy(loB[:], in[:32])
	for i := 0; i < 32; i++ {
		midB[i] = (in[31+i] >> 7) | (in[32+i] << 1)
	}
	top2 := uint64(in[63] >> 6)

	lo := feFromBytes255(loB)
	mid := feFromBytes255(midB)
	feZeroizeBytes(loB[:])
	feZeroizeBytes(midB[:])

	var h fe
	for i := 0; i < 5; i++ {
		h[i] = lo[i] + 19*mid[i]
	}
	h[0] += 361 * top2
	feCarry(&h)
	feReduce(&h)
	feZeroize(&lo)
	feZeroize(&mid)
	return h
}

func feToBytes(h fe) [32]byte {
	feReduce(&h)
	var out [32]byte
	w0 := h[0] | (h[1] << 51)
	w1 := (h[1] >> 13) | (h[2] << 38)
	w2 := (h[2] >> 26) | (h[3] << 25)
	w3 := (h[3] >> 39) | (h[4] << 12)
	binary.LittleEndian.PutUint64(out[0:8], w0)
	binary.LittleEndian.PutUint64(out[8:16], w1)
	binary.LittleEndian.PutUint64(out[16:24], w2)
	binary.LittleEndian.PutUint64(out[24:32], w3)
	feZeroize(&h)
	return out
}

func feEqual(a, b fe) uint64 {
	ab := feToBytes(a)
	bb := feToBytes(b)
	eq := uint64(subtle.ConstantTimeCompare(ab[:], bb[:]))
	feZeroizeBytes(ab[:])
	feZeroizeBytes(bb[:])
	return eq
}

func feIsZero(a fe) uint64 {
	return feEqual(a, feZero)
}

func feZeroizeBytes(b []byte) {
	ZeroizeMemory(b)
}

// mul64 thực hiện phép nhân không dấu 64x64 -> 128-bit thuần Go chuẩn portable (không dùng math/big).
func mul64(x, y uint64) (hi, lo uint64) {
	const mask32 = (1 << 32) - 1
	x0, x1 := x&mask32, x>>32
	y0, y1 := y&mask32, y>>32

	w0 := x0 * y0
	t := x1*y0 + (w0 >> 32)
	w1 := t & mask32
	w2 := t >> 32
	w1 += x0 * y1
	hi = x1*y1 + w2 + (w1 >> 32)
	lo = x * y
	return hi, lo
}

// mapToCurve25519Elligator2 ánh xạ hằng thời phần tử trường u in GF(2^255 - 19) lên tọa độ X hợp lệ trên
// đường cong Curve25519 (v^2 = u^3 + 486662*u^2 + u) theo RFC 9380 Section 6.7.1 với Z = 2 (non-square).
func mapToCurve25519Elligator2(u fe) fe {
	// tv1 = Z * u^2 = 2 * u^2
	u2 := feSquare(u)
	tv1 := feAdd(u2, u2)
	// d = 1 + tv1 (trong GF(2^255-19), -1/2 không chính phương nên 1 + 2u^2 != 0; vẫn bảo vệ phòng thủ constant-time)
	d := feAdd(feOne, tv1)
	feCMove(&d, &feOne, feIsZero(d))
	invD := feInvert(d)

	// x1 = -A / (1 + 2u^2)
	x1 := feNeg(feMul(feA, invD))
	// gx1 = x1^3 + A*x1^2 + x1
	x1Sq := feSquare(x1)
	poly := feAdd(feAdd(x1Sq, feMul(feA, x1)), feOne)
	gx1 := feMul(x1, poly)

	// x2 = -x1 - A (nếu gx1 không phải số chính phương thì g(x2) = 2*u^2 * gx1 chắc chắn chính phương vì Z=2 non-square)
	x2 := feSub(feNeg(x1), feA)

	leg := feLegendre(gx1)
	isSq := feEqual(leg, feOne) | feIsZero(gx1)

	res := x2
	feCMove(&res, &x1, isSq)
	// Nếu đầu vào u == 0 (gây ra x2 = 0 là điểm cấp 2), chọn x1 = -A nhưng CPaceGenerator đã chặn u == 0.
	feZeroize(&u2)
	feZeroize(&tv1)
	feZeroize(&d)
	feZeroize(&invD)
	feZeroize(&x1)
	feZeroize(&x1Sq)
	feZeroize(&poly)
	feZeroize(&gx1)
	feZeroize(&x2)
	feZeroize(&leg)
	return res
}

// CPaceGenerator dẫn xuất điểm sinh công khai G = Map2Curve(H(DSI || PRS || SessionID || AD)) trên Curve25519
// bằng Elligator2 hằng thời [5]uint64 không chạm *math/big.Int (miễn nhiễm lớp lỗi Dragondoom bin2bn #31).
func CPaceGenerator(prs []byte, sessionID []byte, ad []byte) ([32]byte, error) {
	var gen [32]byte
	if len(prs) == 0 {
		return gen, errors.New("cpace: prs khong duoc de trong")
	}
	for ctr := byte(0); ctr < 16; ctr++ {
		h := sha512.New()
		h.Write([]byte("CROC_CPACE_CURVE25519_V1"))
		h.Write([]byte{ctr})
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(prs)))
		h.Write(lenBuf[:])
		h.Write(prs)
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(sessionID)))
		h.Write(lenBuf[:])
		h.Write(sessionID)
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ad)))
		h.Write(lenBuf[:])
		h.Write(ad)
		var digest [64]byte
		h.Sum(digest[:0])
		h.Reset()

		u := feFromBytes64(digest)
		ZeroizeMemory(digest[:])
		if feIsZero(u) == 1 {
			feZeroize(&u)
			continue
		}
		x := mapToCurve25519Elligator2(u)
		feZeroize(&u)
		if feIsZero(x) == 1 {
			feZeroize(&x)
			continue
		}
		gen = feToBytes(x)
		feZeroize(&x)
		var zero32 [32]byte
		if subtle.ConstantTimeCompare(gen[:], zero32[:]) != 1 {
			return gen, nil
		}
	}
	return gen, errors.New("cpace: khong tim thay diem sinh hop le")
}

// GenerateCPaceScalar sinh khóa vô hướng 32-byte ngẫu nhiên đã clamp theo RFC 7748 (x mod 8 = 0 để khử cofactor).
func GenerateCPaceScalar() ([]byte, error) {
	scalar := make([]byte, 32)
	if _, err := rand.Read(scalar); err != nil {
		ZeroizeMemory(scalar)
		return nil, fmt.Errorf("cpace: sinh scalar that bai: %w", err)
	}
	scalar[0] &= 248
	scalar[31] = (scalar[31] & 127) | 64
	return scalar, nil
}

// CPaceScalarMult tính tích vô hướng scalar * point trên Curve25519 qua ecdh.X25519 hằng thời
// và từ chối mọi điểm con cấp nhỏ (kết quả toàn 0).
func CPaceScalarMult(scalar []byte, point []byte) ([]byte, error) {
	if len(scalar) != 32 || len(point) != 32 {
		return nil, errors.New("cpace: scalar va point phai dung 32 bytes")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(point, zero32[:]) == 1 {
		return nil, errors.New("cpace: tu choi diem dau vao toan 0")
	}
	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, fmt.Errorf("cpace: scalar X25519 khong hop le: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(point)
	if err != nil {
		return nil, fmt.Errorf("cpace: point Curve25519 khong hop le: %w", err)
	}
	out, err := priv.ECDH(pub)
	_ = priv
	if err != nil {
		return nil, fmt.Errorf("cpace: X25519 that bai (low-order point): %w", err)
	}
	if subtle.ConstantTimeCompare(out, zero32[:]) == 1 {
		ZeroizeMemory(out)
		return nil, errors.New("cpace: tu choi bi mat CPace toan 0 (small subgroup)")
	}
	return out, nil
}
