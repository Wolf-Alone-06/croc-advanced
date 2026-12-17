package relay_mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
)

var (
	// ErrBlockAEADFailed báo lỗi giải mã hoặc xác thực AEAD khối dữ liệu đầu-cuối (E2EE).
	ErrBlockAEADFailed = errors.New("xac thuc hoac giai ma AEAD khoi du lieu that bai")
)

// GF(256) với đa thức nguyên thủy 0x11d (x^8 + x^4 + x^3 + x^2 + 1) cho mã xóa Reed-Solomon hệ thống.
var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfMulTable [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x >= 256 {
			x ^= 0x11d
		}
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			gfMulTable[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
}

func gfMul(a, b byte) byte {
	return gfMulTable[a][b]
}

// gfAddMulSlice thực hiện dst[i] ^= c * src[i] trong GF(256) không nhánh rẽ theo hàng bảng nhân precomputed.
func gfAddMulSlice(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	if c == 1 {
		for b := 0; b < n; b++ {
			dst[b] ^= src[b]
		}
		return
	}
	row := &gfMulTable[c]
	for b := 0; b < n; b++ {
		dst[b] ^= row[src[b]]
	}
}

func gfInv(a byte) (byte, error) {
	if a == 0 {
		return 0, errors.New("khong the nghich dao phan tu 0 trong GF(256)")
	}
	return gfExp[255-int(gfLog[a])], nil
}

// cauchyCoeff trả về phần tử (k+i ^ j)^(-1) của ma trận Cauchy hệ thống kích thước r x k.
// Mọi ma trận con vuông của ma trận Cauchy trên GF(256) đều khả nghịch khi k + r <= 255.
func cauchyCoeff(k, i, j int) byte {
	x := byte(k + i)
	y := byte(j)
	inv, _ := gfInv(x ^ y)
	return inv
}

func invertMatrixGF256(mat [][]byte) ([][]byte, error) {
	n := len(mat)
	aug := make([][]byte, n)
	for i := 0; i < n; i++ {
		aug[i] = make([]byte, 2*n)
		copy(aug[i][:n], mat[i])
		aug[i][n+i] = 1
	}

	for col := 0; col < n; col++ {
		pivot := -1
		for r := col; r < n; r++ {
			if aug[r][col] != 0 {
				pivot = r
				break
			}
		}
		if pivot == -1 {
			return nil, errors.New("ma tran suy bien khi giai ma RS GF(256)")
		}
		if pivot != col {
			aug[col], aug[pivot] = aug[pivot], aug[col]
		}
		invPivot, err := gfInv(aug[col][col])
		if err != nil {
			return nil, err
		}
		for c := 0; c < 2*n; c++ {
			aug[col][c] = gfMul(aug[col][c], invPivot)
		}
		for r := 0; r < n; r++ {
			if r == col || aug[r][col] == 0 {
				continue
			}
			factor := aug[r][col]
			for c := 0; c < 2*n; c++ {
				aug[r][c] ^= gfMul(factor, aug[col][c])
			}
		}
	}

	inv := make([][]byte, n)
	for i := 0; i < n; i++ {
		inv[i] = make([]byte, n)
		copy(inv[i], aug[i][n:])
	}
	return inv, nil
}

// FECShard đại diện cho một mảnh dữ liệu hoặc mảnh parity được bảo vệ MAC có khóa (HMAC-SHA256) theo từng mảnh.
type FECShard struct {
	BlockID      uint64
	ShardIndex   int
	DataShards   int
	ParityShards int
	OrigLen      int
	Payload      []byte
	MAC          [32]byte
}

// ComputeShardMAC tính thẻ xác thực HMAC-SHA256 dùng khóa phiên sessionKey bao trùm siêu dữ liệu và tải trọng mảnh.
// Chống Byzantine Relay sửa tải trọng/siêu dữ liệu rồi tự tính lại băm không khóa.
func (s *FECShard) ComputeShardMAC(sessionKey []byte) ([32]byte, error) {
	var out [32]byte
	if len(sessionKey) == 0 {
		return out, errors.New("sessionKey khong duoc de trong khi tinh MAC fec shard")
	}
	h := hmac.New(sha256.New, sessionKey)
	h.Write([]byte("CROC_FEC_SHARD_MAC_V1:"))
	var hdr [24]byte
	binary.BigEndian.PutUint64(hdr[0:8], s.BlockID)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(s.ShardIndex))
	binary.BigEndian.PutUint32(hdr[12:16], uint32(s.DataShards))
	binary.BigEndian.PutUint32(hdr[16:20], uint32(s.ParityShards))
	binary.BigEndian.PutUint32(hdr[20:24], uint32(s.OrigLen))
	h.Write(hdr[:])
	h.Write(s.Payload)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// VerifyMAC kiểm tra thẻ HMAC-SHA256 có khóa theo thời gian hằng trước khi đưa mảnh vào giải mã RS.
func (s *FECShard) VerifyMAC(sessionKey []byte) bool {
	if len(sessionKey) == 0 {
		return false
	}
	expected, err := s.ComputeShardMAC(sessionKey)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected[:], s.MAC[:]) == 1
}

// MarshalBinary đóng gói FECShard thành khung nhị phân gọn nhẹ gửi qua WebTunnel/RelayMesh.
func (s *FECShard) MarshalBinary() []byte {
	out := make([]byte, 56+len(s.Payload))
	binary.BigEndian.PutUint64(out[0:8], s.BlockID)
	binary.BigEndian.PutUint32(out[8:12], uint32(s.ShardIndex))
	binary.BigEndian.PutUint32(out[12:16], uint32(s.DataShards))
	binary.BigEndian.PutUint32(out[16:20], uint32(s.ParityShards))
	binary.BigEndian.PutUint32(out[20:24], uint32(s.OrigLen))
	copy(out[24:56], s.MAC[:])
	copy(out[56:], s.Payload)
	return out
}

// UnmarshalFECShard giải gói nhị phân thành FECShard.
func UnmarshalFECShard(raw []byte) (FECShard, error) {
	var s FECShard
	if len(raw) < 56 {
		return s, errors.New("fec shard qua ngan")
	}
	s.BlockID = binary.BigEndian.Uint64(raw[0:8])
	s.ShardIndex = int(int32(binary.BigEndian.Uint32(raw[8:12])))
	s.DataShards = int(int32(binary.BigEndian.Uint32(raw[12:16])))
	s.ParityShards = int(int32(binary.BigEndian.Uint32(raw[16:20])))
	s.OrigLen = int(int32(binary.BigEndian.Uint32(raw[20:24])))
	copy(s.MAC[:], raw[24:56])
	s.Payload = make([]byte, len(raw)-56)
	copy(s.Payload, raw[56:])
	return s, nil
}

// EncodeBlock mã hóa khối dữ liệu thành k mảnh gốc + r mảnh parity hệ thống GF(256) kèm HMAC-SHA256 từng mảnh.
func EncodeBlock(blockID uint64, data []byte, k, r int, sessionKey []byte) ([]FECShard, error) {
	if len(sessionKey) == 0 {
		return nil, errors.New("sessionKey khong duoc de trong khi ma hoa fec block")
	}
	if k < 1 || r < 0 || k+r > 255 {
		return nil, fmt.Errorf("tham so RS khong hop le: k=%d r=%d (yeu cau k>=1, r>=0, k+r<=255)", k, r)
	}
	origLen := len(data)
	shardSize := (origLen + k - 1) / k
	if shardSize == 0 {
		shardSize = 1
	}

	shards := make([]FECShard, k+r)
	for j := 0; j < k; j++ {
		buf := make([]byte, shardSize)
		start := j * shardSize
		if start < origLen {
			copy(buf, data[start:minInt(start+shardSize, origLen)])
		}
		shards[j] = FECShard{
			BlockID:      blockID,
			ShardIndex:   j,
			DataShards:   k,
			ParityShards: r,
			OrigLen:      origLen,
			Payload:      buf,
		}
		mac, err := shards[j].ComputeShardMAC(sessionKey)
		if err != nil {
			return nil, err
		}
		shards[j].MAC = mac
	}

	for i := 0; i < r; i++ {
		pBuf := make([]byte, shardSize)
		for j := 0; j < k; j++ {
			gfAddMulSlice(pBuf, shards[j].Payload, cauchyCoeff(k, i, j))
		}
		shards[k+i] = FECShard{
			BlockID:      blockID,
			ShardIndex:   k + i,
			DataShards:   k,
			ParityShards: r,
			OrigLen:      origLen,
			Payload:      pBuf,
		}
		mac, err := shards[k+i].ComputeShardMAC(sessionKey)
		if err != nil {
			return nil, err
		}
		shards[k+i].MAC = mac
	}
	return shards, nil
}

// DecodeResult chứa dữ liệu khôi phục đầy đủ hoặc các mảnh gốc giải mã một phần (Paper 01 §IV.E).
type DecodeResult struct {
	Recovered      bool
	Data           []byte
	PartialShards  map[int][]byte
	ValidCount     int
	CorruptedCount int
}

type fecBlockMeta struct {
	blockID    uint64
	dataShards int
	origLen    int
}

// DecodeBlock xác thực MAC có khóa từng mảnh trước khi tin siêu dữ liệu, kiểm tra nhất quán giữa các mảnh hợp lệ
// và giải mã Reed-Solomon nếu thu đủ >= k mảnh sạch.
func DecodeBlock(shards []FECShard, sessionKey []byte) (DecodeResult, error) {
	if len(sessionKey) == 0 {
		return DecodeResult{}, errors.New("sessionKey khong duoc de trong khi xac thuc fec shard")
	}
	return decodeBlockCore(shards, sessionKey, true)
}

// DecodeVerifiedBlock giải mã Reed-Solomon trên tập mảnh đã được caller xác thực HMAC-SHA256 trước đó (tránh băm lặp 2 lần).
func DecodeVerifiedBlock(shards []FECShard) (DecodeResult, error) {
	return decodeBlockCore(shards, nil, false)
}

func decodeBlockCore(shards []FECShard, sessionKey []byte, verifyMAC bool) (DecodeResult, error) {
	var res DecodeResult
	if len(shards) == 0 {
		return res, errors.New("khong co fec shard nao de giai ma")
	}

	// Bước 1: Xác thực giới hạn cấu trúc và (nếu chưa kiểm trước) HMAC-SHA256 của TỪNG mảnh trước khi tin bất kỳ metadata nào.
	type metaGroup struct {
		meta      fecBlockMeta
		maxParity int
		shards    map[int]FECShard
	}
	groups := make(map[fecBlockMeta]*metaGroup)
	var groupOrder []fecBlockMeta
	totalVerified := 0

	for _, s := range shards {
		if s.DataShards < 1 || s.ParityShards < 0 || s.DataShards+s.ParityShards > 255 || s.OrigLen < 0 {
			res.CorruptedCount++
			continue
		}
		if s.ShardIndex < 0 || s.ShardIndex >= s.DataShards+s.ParityShards {
			res.CorruptedCount++
			continue
		}
		expectedSize := (s.OrigLen + s.DataShards - 1) / s.DataShards
		if expectedSize == 0 {
			expectedSize = 1
		}
		if len(s.Payload) != expectedSize {
			res.CorruptedCount++
			continue
		}
		if verifyMAC && !s.VerifyMAC(sessionKey) {
			res.CorruptedCount++
			continue
		}

		totalVerified++
		meta := fecBlockMeta{
			blockID:    s.BlockID,
			dataShards: s.DataShards,
			origLen:    s.OrigLen,
		}
		grp, exists := groups[meta]
		if !exists {
			grp = &metaGroup{
				meta:      meta,
				maxParity: s.ParityShards,
				shards:    make(map[int]FECShard),
			}
			groups[meta] = grp
			groupOrder = append(groupOrder, meta)
		} else if s.ParityShards > grp.maxParity {
			// Cho phép gộp các mảnh hợp lệ cùng Cauchy matrix khi số parity tăng qua các lần thử lại.
			grp.maxParity = s.ParityShards
		}
		if existing, dup := grp.shards[s.ShardIndex]; !dup {
			grp.shards[s.ShardIndex] = s
		} else if !bytes.Equal(existing.Payload, s.Payload) {
			res.CorruptedCount++
		}
	}

	if totalVerified == 0 {
		return res, errors.New("khong co fec shard hop le nao vuot qua xac thuc MAC")
	}

	// Bước 2: Chọn nhóm siêu dữ liệu nhất quán có nhiều mảnh sạch nhất (ưu tiên nhóm đã đủ >= k mảnh).
	var chosen *metaGroup
	for _, meta := range groupOrder {
		grp := groups[meta]
		if chosen == nil {
			chosen = grp
			continue
		}
		grpReady := len(grp.shards) >= grp.meta.dataShards
		chosenReady := len(chosen.shards) >= chosen.meta.dataShards
		if (grpReady && !chosenReady) || (grpReady == chosenReady && len(grp.shards) > len(chosen.shards)) {
			chosen = grp
		}
	}
	for _, meta := range groupOrder {
		if meta != chosen.meta {
			res.CorruptedCount += len(groups[meta].shards)
		}
	}

	k := chosen.meta.dataShards
	r := chosen.maxParity
	origLen := chosen.meta.origLen
	shardSize := (origLen + k - 1) / k
	if shardSize == 0 {
		shardSize = 1
	}
	unique := chosen.shards

	res.ValidCount = len(unique)
	res.PartialShards = make(map[int][]byte)
	for j := 0; j < k; j++ {
		if ds, ok := unique[j]; ok {
			cp := make([]byte, len(ds.Payload))
			copy(cp, ds.Payload)
			res.PartialShards[j] = cp
		}
	}

	// Giao khối một phần khi chưa thu đủ k mảnh sạch (Paper 01 §IV.E Partial-block delivery)
	if len(unique) < k {
		return res, nil
	}

	// Nhanh gọn nếu toàn bộ k mảnh dữ liệu gốc đều đã nhận sạch
	if len(res.PartialShards) == k {
		out := make([]byte, 0, k*shardSize)
		for j := 0; j < k; j++ {
			out = append(out, res.PartialShards[j]...)
		}
		res.Data = out[:minInt(origLen, len(out))]
		res.Recovered = true
		return res, nil
	}

	// Thu thập đúng k phương trình (ưu tiên giữ mảnh gốc trước rồi lấy parity còn lại)
	eqIndices := make([]int, 0, k)
	for j := 0; j < k && len(eqIndices) < k; j++ {
		if _, ok := unique[j]; ok {
			eqIndices = append(eqIndices, j)
		}
	}
	for i := 0; i < r && len(eqIndices) < k; i++ {
		if _, ok := unique[k+i]; ok {
			eqIndices = append(eqIndices, k+i)
		}
	}

	mat := make([][]byte, k)
	rhs := make([][]byte, k)
	for row, idx := range eqIndices {
		mat[row] = make([]byte, k)
		if idx < k {
			mat[row][idx] = 1
		} else {
			parityRow := idx - k
			for col := 0; col < k; col++ {
				mat[row][col] = cauchyCoeff(k, parityRow, col)
			}
		}
		rhs[row] = unique[idx].Payload
	}

	inv, err := invertMatrixGF256(mat)
	if err != nil {
		return res, err
	}

	recoveredData := make([][]byte, k)
	for j := 0; j < k; j++ {
		if clean, ok := res.PartialShards[j]; ok {
			recoveredData[j] = clean
			continue
		}
		buf := make([]byte, shardSize)
		for row := 0; row < k; row++ {
			gfAddMulSlice(buf, rhs[row], inv[j][row])
		}
		recoveredData[j] = buf
		res.PartialShards[j] = buf
	}

	out := make([]byte, 0, k*shardSize)
	for j := 0; j < k; j++ {
		out = append(out, recoveredData[j]...)
	}
	res.Data = out[:minInt(origLen, len(out))]
	res.Recovered = true
	return res, nil
}

// AdaptiveFECController cài đặt điều khiển dư thừa độc lập bộ lập lịch theo Bài báo 01 (Eq. 1–3).
type AdaptiveFECController struct {
	Alpha float64 // Hệ số an toàn (mặc định 2.0 theo Paper 01 §IV.D)
}

// NewAdaptiveFECController khởi tạo bộ điều khiển Adaptive-FEC chuẩn hóa với alpha (<= 0 đặt mặc định 2.0).
func NewAdaptiveFECController(alpha float64) *AdaptiveFECController {
	if alpha < 1.0 {
		alpha = 2.0
	}
	return &AdaptiveFECController{Alpha: alpha}
}

// ExpectedLoss tính L_hat = sum_i(k_i * p_i) theo Công thức (2) của Bài báo 01.
func (c *AdaptiveFECController) ExpectedLoss(pathCounts map[string]int, pathLoss map[string]float64) float64 {
	expected := 0.0
	for id, ki := range pathCounts {
		if ki <= 0 {
			continue
		}
		pi := pathLoss[id]
		if pi < 0 {
			pi = 0
		} else if pi > 1 {
			pi = 1
		}
		expected += float64(ki) * pi
	}
	return expected
}

// ComputeParityCount tính r = min(k, ceil(alpha * L_hat)) theo Công thức (3) của Bài báo 01.
func (c *AdaptiveFECController) ComputeParityCount(k int, pathCounts map[string]int, pathLoss map[string]float64) int {
	if k <= 0 {
		return 0
	}
	alpha := c.Alpha
	if alpha < 1.0 {
		alpha = 2.0
	}
	lHat := c.ExpectedLoss(pathCounts, pathLoss)
	r := int(math.Ceil(alpha * lHat))
	if r < 0 {
		return 0
	}
	if r > k {
		return k
	}
	return r
}

// CodingRate trả về tỷ lệ mã k / (k + r).
func CodingRate(k, r int) float64 {
	if k <= 0 || k+r <= 0 {
		return 0
	}
	return float64(k) / float64(k+r)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func zeroizeSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func deriveBlockBaseIV(sessionEncKey []byte, transferID [16]byte) ([12]byte, error) {
	var iv [12]byte
	if len(sessionEncKey) != 32 {
		return iv, errors.New("sessionEncKey phai co do dai dung 32 bytes")
	}
	h := hmac.New(sha256.New, sessionEncKey)
	h.Write([]byte("CROC_E2EE_BLOCK_IV_V1:"))
	h.Write(transferID[:])
	sum := h.Sum(nil)
	copy(iv[:], sum[:12])
	zeroizeSlice(sum)
	return iv, nil
}

func constructBlockNonce(baseIV [12]byte, streamID uint32, blockID uint64) [12]byte {
	var ctr [12]byte
	binary.BigEndian.PutUint32(ctr[0:4], streamID)
	binary.BigEndian.PutUint64(ctr[4:12], blockID)
	var nonce [12]byte
	for i := range nonce {
		nonce[i] = baseIV[i] ^ ctr[i]
	}
	return nonce
}

func writeBlockAAD(dst *[47]byte, transferID [16]byte, streamID uint32, blockID uint64) []byte {
	copy(dst[0:19], "CROC_E2EE_BLOCK_V1:")
	copy(dst[19:35], transferID[:])
	binary.BigEndian.PutUint32(dst[35:39], streamID)
	binary.BigEndian.PutUint64(dst[39:47], blockID)
	return dst[:]
}

// SealBlockPayload mã hóa đầu-cuối (AES-256-GCM) một khối dữ liệu hoặc metadata trước khi chia shard FEC.
// Nonce 12 byte là duy nhất theo cặp (streamID, blockID) trộn XOR với baseIV phiên; AAD gắn chặt (transferID, streamID, blockID).
func SealBlockPayload(sessionEncKey []byte, transferID [16]byte, streamID uint32, blockID uint64, plaintext []byte) ([]byte, error) {
	baseIV, err := deriveBlockBaseIV(sessionEncKey, transferID)
	if err != nil {
		return nil, err
	}
	defer zeroizeSlice(baseIV[:])

	block, err := aes.NewCipher(sessionEncKey)
	if err != nil {
		return nil, fmt.Errorf("khoi tao AES-256 that bai: %w", err)
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("khoi tao GCM that bai: %w", err)
	}

	nonce := constructBlockNonce(baseIV, streamID, blockID)
	defer zeroizeSlice(nonce[:])
	var aadBuf [47]byte
	aad := writeBlockAAD(&aadBuf, transferID, streamID, blockID)
	defer zeroizeSlice(aad)

	out := make([]byte, 4, 4+len(plaintext)+aesGCM.Overhead())
	binary.BigEndian.PutUint32(out[:4], streamID)
	out = aesGCM.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// OpenBlockPayload giải mã và xác thực AES-256-GCM khối dữ liệu đã nhận sau khi khôi phục từ Reed-Solomon.
func OpenBlockPayload(sessionEncKey []byte, transferID [16]byte, expectedBlockID uint64, sealed []byte) ([]byte, error) {
	if len(sealed) < 4+16 {
		return nil, ErrBlockAEADFailed
	}
	baseIV, err := deriveBlockBaseIV(sessionEncKey, transferID)
	if err != nil {
		return nil, err
	}
	defer zeroizeSlice(baseIV[:])

	block, err := aes.NewCipher(sessionEncKey)
	if err != nil {
		return nil, fmt.Errorf("khoi tao AES-256 that bai: %w", err)
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("khoi tao GCM that bai: %w", err)
	}

	streamID := binary.BigEndian.Uint32(sealed[:4])
	nonce := constructBlockNonce(baseIV, streamID, expectedBlockID)
	defer zeroizeSlice(nonce[:])
	var aadBuf [47]byte
	aad := writeBlockAAD(&aadBuf, transferID, streamID, expectedBlockID)
	defer zeroizeSlice(aad)

	plain, err := aesGCM.Open(nil, nonce[:], sealed[4:], aad)
	if err != nil {
		return nil, ErrBlockAEADFailed
	}
	return plain, nil
}

const blockCipherWindowSize = 1024 // Cửa sổ bit trượt O(1) (= 16 x uint64) chặn trùng nonce

// ErrBlockReplay báo hiệu phát hiện phát lại hoặc blockID đã giải mã / quá cũ ngoài cửa sổ trượt 1.024 bit.
var ErrBlockReplay = errors.New("tu choi ban ma block phat lai hoac vuot ngoai cua so O(1) 1024-bit")

// BlockCipher giữ trạng thái AEAD cho một phiên truyền tệp và chặn tuyệt đối việc tái sử dụng nonce khi mã hóa
// cũng như chống phát lại (replay protection) theo cửa sổ bit trượt O(1) 1.024 bit (= 16 x uint64) khi giải mã.
type BlockCipher struct {
	mu             sync.Mutex
	key            []byte
	transferID     [16]byte
	streamID       uint32
	baseIV         [12]byte
	gcm            cipher.AEAD
	hasSealed      bool
	maxBlockID     uint64
	seenMask       [blockCipherWindowSize / 64]uint64
	hasOpened      bool
	maxOpenBlockID uint64
	openMask       [blockCipherWindowSize / 64]uint64
	closed         bool
}

// NewBlockCipher khởi tạo bộ mã hóa/giải mã AES-256-GCM E2EE cho phiên truyền tệp.
func NewBlockCipher(sessionEncKey []byte, transferID [16]byte, streamID uint32) (*BlockCipher, error) {
	baseIV, err := deriveBlockBaseIV(sessionEncKey, transferID)
	if err != nil {
		return nil, err
	}
	keyCopy := make([]byte, len(sessionEncKey))
	copy(keyCopy, sessionEncKey)
	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		zeroizeSlice(keyCopy)
		zeroizeSlice(baseIV[:])
		return nil, fmt.Errorf("khoi tao AES-256 that bai: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		zeroizeSlice(keyCopy)
		zeroizeSlice(baseIV[:])
		return nil, fmt.Errorf("khoi tao GCM that bai: %w", err)
	}
	return &BlockCipher{
		key:        keyCopy,
		transferID: transferID,
		streamID:   streamID,
		baseIV:     baseIV,
		gcm:        gcm,
	}, nil
}

func checkWindowBit(has bool, maxID uint64, mask *[blockCipherWindowSize / 64]uint64, blockID uint64) bool {
	if !has || blockID > maxID {
		return true
	}
	diff := maxID - blockID
	if diff >= blockCipherWindowSize {
		return false
	}
	wIdx := int(diff / 64)
	bitMask := uint64(1) << uint(diff%64)
	return (mask[wIdx] & bitMask) == 0
}

func markWindowBit(has *bool, maxID *uint64, mask *[blockCipherWindowSize / 64]uint64, blockID uint64, rejectOld, rejectDup error) error {
	if !*has {
		*has = true
		*maxID = blockID
		mask[0] = 1
		return nil
	}
	if blockID > *maxID {
		shift := blockID - *maxID
		if shift >= blockCipherWindowSize {
			*mask = [blockCipherWindowSize / 64]uint64{}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			var next [blockCipherWindowSize / 64]uint64
			for i := 0; i < len(*mask); i++ {
				dst := i + wordShift
				if dst >= len(next) {
					continue
				}
				next[dst] |= mask[i] << bitShift
				if bitShift > 0 && dst+1 < len(next) {
					next[dst+1] |= mask[i] >> (64 - bitShift)
				}
			}
			*mask = next
		}
		*maxID = blockID
		mask[0] |= 1
		return nil
	}
	diff := *maxID - blockID
	if diff >= blockCipherWindowSize {
		return rejectOld
	}
	wIdx := int(diff / 64)
	bitMask := uint64(1) << uint(diff%64)
	if (mask[wIdx] & bitMask) != 0 {
		return rejectDup
	}
	mask[wIdx] |= bitMask
	return nil
}

func (bc *BlockCipher) markSealedLocked(blockID uint64) error {
	return markWindowBit(
		&bc.hasSealed,
		&bc.maxBlockID,
		&bc.seenMask,
		blockID,
		fmt.Errorf("tu choi blockID=%d qua cu ngoai cua so O(1) chong trung nonce (max=%d)", blockID, bc.maxBlockID),
		fmt.Errorf("tu choi tai su dung nonce AES-GCM cho blockID=%d", blockID),
	)
}

// SealBlock mã hóa một blockID duy nhất (cấm tái dùng cùng blockID để ngăn trùng nonce GCM).
func (bc *BlockCipher) SealBlock(blockID uint64, plaintext []byte) ([]byte, error) {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.closed || bc.gcm == nil {
		return nil, errors.New("block cipher da dong")
	}
	if err := bc.markSealedLocked(blockID); err != nil {
		return nil, err
	}

	nonce := constructBlockNonce(bc.baseIV, bc.streamID, blockID)
	defer zeroizeSlice(nonce[:])
	var aadBuf [47]byte
	aad := writeBlockAAD(&aadBuf, bc.transferID, bc.streamID, blockID)
	defer zeroizeSlice(aad)

	out := make([]byte, 4, 4+len(plaintext)+bc.gcm.Overhead())
	binary.BigEndian.PutUint32(out[:4], bc.streamID)
	out = bc.gcm.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// OpenBlock giải mã và kiểm tra toàn vẹn AES-256-GCM cho expectedBlockID (kiểm tra cả streamID, transferID và chống phát lại 1.024 bit).
func (bc *BlockCipher) OpenBlock(expectedBlockID uint64, sealed []byte) ([]byte, error) {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.closed || bc.gcm == nil {
		return nil, errors.New("block cipher da dong")
	}
	if len(sealed) < 4+bc.gcm.Overhead() {
		return nil, ErrBlockAEADFailed
	}
	streamID := binary.BigEndian.Uint32(sealed[:4])
	if bc.streamID != 0 && streamID != bc.streamID {
		return nil, ErrBlockAEADFailed
	}
	if !checkWindowBit(bc.hasOpened, bc.maxOpenBlockID, &bc.openMask, expectedBlockID) {
		return nil, ErrBlockReplay
	}
	nonce := constructBlockNonce(bc.baseIV, streamID, expectedBlockID)
	defer zeroizeSlice(nonce[:])
	var aadBuf [47]byte
	aad := writeBlockAAD(&aadBuf, bc.transferID, streamID, expectedBlockID)
	defer zeroizeSlice(aad)

	plain, err := bc.gcm.Open(nil, nonce[:], sealed[4:], aad)
	if err != nil {
		return nil, ErrBlockAEADFailed
	}
	// Chỉ đánh dấu cửa sổ chống replay SAU khi AES-GCM xác thực thành công để gói giả không thể khóa blockID thật.
	if rerr := markWindowBit(&bc.hasOpened, &bc.maxOpenBlockID, &bc.openMask, expectedBlockID, ErrBlockReplay, ErrBlockReplay); rerr != nil {
		zeroizeSlice(plain)
		return nil, rerr
	}
	return plain, nil
}

// Close xóa sạch khóa phiên và IV khỏi RAM.
func (bc *BlockCipher) Close() error {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	zeroizeSlice(bc.key)
	zeroizeSlice(bc.baseIV[:])
	bc.key = nil
	bc.gcm = nil
	bc.hasSealed = false
	bc.maxBlockID = 0
	bc.seenMask = [blockCipherWindowSize / 64]uint64{}
	bc.hasOpened = false
	bc.maxOpenBlockID = 0
	bc.openMask = [blockCipherWindowSize / 64]uint64{}
	bc.closed = true
	return nil
}
