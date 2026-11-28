package signer

// Checking that an ML-DSA-44 private key belongs to a public key (FIPS 204).
//
// A line-for-line port of vouch/mldsa_check.py, the Python reference. It
// recomputes what key generation would have made from the private key's own
// parts and compares byte for byte:
//
//  1. The private key starts with rho, K and tr, then holds s1, s2 and t0.
//  2. Every s1 and s2 coefficient must be in range (a 3-bit field of at most 4).
//  3. t = A·s1 + s2, with A expanded from rho (FIPS 204 Algorithms 30, 32, 41, 42).
//  4. t splits into t1 and t0 (Power2Round, Algorithm 35).
//  5. rho and t1 must give the public key exactly, tr must be SHAKE256 of that
//     public key, and the computed t0 must be the saved t0.
//
// K is the private key's signing seed. Any K makes a working key, so it is not
// checked. No signature is made, so the answer never changes between runs.

import (
	"bytes"
	"crypto/sha3"
	"crypto/subtle"
)

const (
	mldsaQ     = 8380417
	mldsaN     = 256
	mldsaKRows = 4 // k
	mldsaLCols = 4 // l
	mldsaEta   = 2
	mldsaD     = 13

	// MLDSA44PublicKeyBytes and MLDSA44SecretKeyBytes are the sizes of the
	// raw FIPS 204 encodings.
	MLDSA44PublicKeyBytes = 32 + mldsaKRows*320
	MLDSA44SecretKeyBytes = 32 + 32 + 64 + (mldsaLCols+mldsaKRows)*96 + mldsaKRows*416
)

func bitReverse8(m int) int {
	out := 0
	for i := 0; i < 8; i++ {
		out = out<<1 | m&1
		m >>= 1
	}
	return out
}

func powMod(base, exp, mod int64) int64 {
	result := int64(1)
	base %= mod
	for exp > 0 {
		if exp&1 == 1 {
			result = result * base % mod
		}
		base = base * base % mod
		exp >>= 1
	}
	return result
}

// mldsaZetas[m] = 1753^brv8(m) mod q, where 1753 is the 512th root of unity
// FIPS 204 uses.
var mldsaZetas, mldsaNInverse = func() ([mldsaN]int64, int64) {
	var z [mldsaN]int64
	for m := range z {
		z[m] = powMod(1753, int64(bitReverse8(m)), mldsaQ)
	}
	return z, powMod(mldsaN, mldsaQ-2, mldsaQ)
}()

// mldsaMod reduces x into [0, q).
func mldsaMod(x int64) int64 { return (x%mldsaQ + mldsaQ) % mldsaQ }

func mldsaNTT(in []int64) []int64 {
	w := append([]int64(nil), in...)
	m := 0
	for length := 128; length >= 1; length /= 2 {
		for start := 0; start < mldsaN; start += 2 * length {
			m++
			z := mldsaZetas[m]
			for j := start; j < start+length; j++ {
				t := z * w[j+length] % mldsaQ
				w[j+length] = mldsaMod(w[j] - t)
				w[j] = (w[j] + t) % mldsaQ
			}
		}
	}
	return w
}

func mldsaNTTInverse(in []int64) []int64 {
	w := append([]int64(nil), in...)
	m := mldsaN
	for length := 1; length < mldsaN; length *= 2 {
		for start := 0; start < mldsaN; start += 2 * length {
			m--
			z := mldsaMod(-mldsaZetas[m])
			for j := start; j < start+length; j++ {
				t := w[j]
				w[j] = (t + w[j+length]) % mldsaQ
				w[j+length] = z * mldsaMod(t-w[j+length]) % mldsaQ
			}
		}
	}
	for i := range w {
		w[i] = mldsaNInverse * w[i] % mldsaQ
	}
	return w
}

// mldsaRejNTTPoly is RejNTTPoly: 256 coefficients below q, read 3 bytes at a
// time from SHAKE128.
func mldsaRejNTTPoly(seed []byte) []int64 {
	size := 3 * 320
	for {
		stream := sha3.SumSHAKE128(seed, size)
		out := make([]int64, 0, mldsaN)
		for i := 0; i < size-2; i += 3 {
			z := int64(stream[i]) | int64(stream[i+1])<<8 | int64(stream[i+2]&0x7F)<<16
			if z < mldsaQ {
				out = append(out, z)
				if len(out) == mldsaN {
					return out
				}
			}
		}
		size *= 2
	}
}

// mldsaUnpack reads count fields of bits bits each, least significant first.
func mldsaUnpack(data []byte, bits, count int) []int64 {
	out := make([]int64, count)
	for i := range out {
		var v int64
		for b := 0; b < bits; b++ {
			at := i*bits + b
			v |= int64(data[at/8]>>(at%8)&1) << b
		}
		out[i] = v
	}
	return out
}

// mldsaPack writes values as fields of bits bits each, least significant first.
func mldsaPack(values []int64, bits int) []byte {
	out := make([]byte, len(values)*bits/8)
	for i, v := range values {
		for b := 0; b < bits; b++ {
			if v>>b&1 == 1 {
				at := i*bits + b
				out[at/8] |= 1 << (at % 8)
			}
		}
	}
	return out
}

// MLDSA44KeysMatch reports whether secretKey is the ML-DSA-44 private key of
// publicKey. Both are the raw FIPS 204 encodings. It is false for any length,
// range or value that key generation could not have produced.
func MLDSA44KeysMatch(publicKey, secretKey []byte) bool {
	if len(publicKey) != MLDSA44PublicKeyBytes || len(secretKey) != MLDSA44SecretKeyBytes {
		return false
	}

	rho := secretKey[0:32]
	tr := secretKey[64:128]
	offset := 128
	var sPolys [][]int64
	for p := 0; p < mldsaLCols+mldsaKRows; p++ {
		fields := mldsaUnpack(secretKey[offset:offset+96], 3, mldsaN)
		poly := make([]int64, mldsaN)
		for i, f := range fields {
			if f > 2*mldsaEta {
				return false
			}
			poly[i] = mldsaMod(mldsaEta - f)
		}
		sPolys = append(sPolys, poly)
		offset += 96
	}
	s1 := sPolys[:mldsaLCols]
	s2 := sPolys[mldsaLCols:]
	savedT0 := secretKey[offset:]

	s1Hat := make([][]int64, len(s1))
	for i, p := range s1 {
		s1Hat[i] = mldsaNTT(p)
	}
	var t1Bytes, t0Bytes []byte
	for r := 0; r < mldsaKRows; r++ {
		acc := make([]int64, mldsaN)
		for s := 0; s < mldsaLCols; s++ {
			aHat := mldsaRejNTTPoly(append(append([]byte{}, rho...), byte(s), byte(r)))
			bHat := s1Hat[s]
			for i := 0; i < mldsaN; i++ {
				acc[i] = (acc[i] + aHat[i]*bHat[i]) % mldsaQ
			}
		}
		t := mldsaNTTInverse(acc)
		t1 := make([]int64, 0, mldsaN)
		t0Fields := make([]int64, 0, mldsaN)
		for i := 0; i < mldsaN; i++ {
			value := (t[i] + s2[r][i]) % mldsaQ
			low := value % (1 << mldsaD)
			if low > 1<<(mldsaD-1) {
				low -= 1 << mldsaD
			}
			t1 = append(t1, (value-low)>>mldsaD)
			t0Fields = append(t0Fields, 1<<(mldsaD-1)-low)
		}
		t1Bytes = append(t1Bytes, mldsaPack(t1, 10)...)
		t0Bytes = append(t0Bytes, mldsaPack(t0Fields, 13)...)
	}

	if !bytes.Equal(append(append([]byte{}, rho...), t1Bytes...), publicKey) {
		return false
	}
	if !bytes.Equal(sha3.SumSHAKE256(publicKey, 64), tr) {
		return false
	}
	return subtle.ConstantTimeCompare(t0Bytes, savedT0) == 1
}
