// Strict Ed25519 checks, matching the Rust core's verify_strict.
//
// crypto/ed25519 accepts some public keys and signatures that the Rust core
// refuses: a public key whose y coordinate is written in a non-canonical way
// (y >= p), and keys or signature R values that are points of small order.
// A small-order public key is dangerous: with it, a signature made without any
// private key verifies for every message. So every Ed25519 check in this
// package goes through these helpers, and every implementation of Vouch
// Protocol refuses the same inputs.
//
// The small-order points are not copied from a list. A point is small order
// when eight times the point is the identity, and that is computed here with
// the curve's own doubling formula.

package signer

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

var (
	// edP is the field prime 2^255 - 19.
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// edD is the curve constant d = -121665 / 121666 mod p.
	edD = func() *big.Int {
		num := new(big.Int).Sub(edP, big.NewInt(121665))
		inv := new(big.Int).ModInverse(big.NewInt(121666), edP)
		return num.Mul(num, inv).Mod(num, edP)
	}()
)

// Errors from the strict Ed25519 checks.
var (
	ErrEd25519KeyLength     = errors.New("Ed25519 public key must be 32 bytes")
	ErrEd25519NonCanonical  = errors.New("Ed25519 point is not canonically encoded")
	ErrEd25519NotOnCurve    = errors.New("Ed25519 point is not on the curve")
	ErrEd25519SmallOrder    = errors.New("Ed25519 point has small order")
	errEd25519EncodingBytes = errors.New("Ed25519 point encoding must be 32 bytes")
)

// edPoint is an affine point on edwards25519.
type edPoint struct{ x, y *big.Int }

// decodeEdPoint decodes a 32-byte point encoding (RFC 8032 section 5.1.3) and
// refuses a non-canonical y, a point off the curve, and the "negative zero"
// x encoding.
func decodeEdPoint(enc []byte) (edPoint, error) {
	if len(enc) != 32 {
		return edPoint{}, errEd25519EncodingBytes
	}
	le := make([]byte, 32)
	copy(le, enc)
	sign := le[31] >> 7
	le[31] &= 0x7f
	// Little-endian to big-endian for big.Int.
	be := make([]byte, 32)
	for i := range le {
		be[31-i] = le[i]
	}
	y := new(big.Int).SetBytes(be)
	if y.Cmp(edP) >= 0 {
		return edPoint{}, ErrEd25519NonCanonical
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, edP)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, edP)
	v := new(big.Int).Mul(edD, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, edP)
	vInv := new(big.Int).ModInverse(v, edP)
	if vInv == nil {
		return edPoint{}, ErrEd25519NotOnCurve
	}
	x2 := new(big.Int).Mul(u, vInv)
	x2.Mod(x2, edP)
	x := new(big.Int).ModSqrt(x2, edP)
	if x == nil {
		return edPoint{}, ErrEd25519NotOnCurve
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, ErrEd25519NotOnCurve
	}
	if uint8(x.Bit(0)) != sign {
		x.Sub(edP, x)
	}
	return edPoint{x: x, y: y}, nil
}

// double returns 2P with the complete twisted Edwards formula for a = -1:
// x3 = 2xy / (1 + d x^2 y^2), y3 = (y^2 + x^2) / (1 - d x^2 y^2).
func (p edPoint) double() edPoint {
	x2 := new(big.Int).Mul(p.x, p.x)
	x2.Mod(x2, edP)
	y2 := new(big.Int).Mul(p.y, p.y)
	y2.Mod(y2, edP)
	dxy := new(big.Int).Mul(edD, x2)
	dxy.Mul(dxy, y2)
	dxy.Mod(dxy, edP)

	xNum := new(big.Int).Mul(p.x, p.y)
	xNum.Lsh(xNum, 1)
	xDen := new(big.Int).Add(big.NewInt(1), dxy)
	xDen.Mod(xDen, edP)
	yNum := new(big.Int).Add(y2, x2)
	yDen := new(big.Int).Sub(big.NewInt(1), dxy)
	yDen.Mod(yDen, edP)

	x3 := xNum.Mul(xNum, new(big.Int).ModInverse(xDen, edP))
	x3.Mod(x3, edP)
	y3 := yNum.Mul(yNum, new(big.Int).ModInverse(yDen, edP))
	y3.Mod(y3, edP)
	return edPoint{x: x3, y: y3}
}

// isIdentity reports whether p is the neutral point (0, 1).
func (p edPoint) isIdentity() bool {
	return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0
}

// smallOrder reports whether 8P is the identity (the curve's cofactor is 8).
func (p edPoint) smallOrder() bool {
	return p.double().double().double().isIdentity()
}

// CheckEd25519PublicKey reports why an Ed25519 public key is unusable: a wrong
// length, a non-canonical encoding, a point off the curve, or a point of small
// order. It returns nil for a key that is safe to verify with.
func CheckEd25519PublicKey(pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrEd25519KeyLength
	}
	pt, err := decodeEdPoint(pub)
	if err != nil {
		return err
	}
	if pt.smallOrder() {
		return ErrEd25519SmallOrder
	}
	return nil
}

// verifyEd25519Strict checks an Ed25519 signature the way the Rust core's
// verify_strict does: the key must pass CheckEd25519PublicKey, the signature
// must be 64 bytes, its R must be a canonical point that is not of small
// order, and S must be below the group order (crypto/ed25519 checks S). It
// never panics, whatever the lengths.
func verifyEd25519Strict(pub, message, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	if CheckEd25519PublicKey(pub) != nil {
		return false
	}
	r, err := decodeEdPoint(sig[:32])
	if err != nil || r.smallOrder() {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), message, sig)
}

// VerifyEd25519Strict is the exported form of the strict check, for callers
// outside this package that verify raw Ed25519 signatures.
func VerifyEd25519Strict(pub, message, sig []byte) bool {
	return verifyEd25519Strict(pub, message, sig)
}
