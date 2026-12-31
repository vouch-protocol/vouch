// Package robotics ports the Vouch robotics primitives to Go, byte-identical
// with the Python vouch.robotics package and the TypeScript SDK. This file
// covers hardware-rooted robot identity (Phase 5.1): a RobotIdentityCredential
// is an eddsa-jcs-2022 VC whose subject carries make, model, serial, a lifecycle
// history, and a hardwareRoot block. The hardware root signs a binding over
// (robot DID, robot key), so the software identity key is provably bound to a
// specific piece of hardware. Verification checks both the credential proof and
// the hardware attestation.
package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	vcContextV2       = "https://www.w3.org/ns/credentials/v2"
	vouchContextV1    = "https://vouch-protocol.com/contexts/v1"
	RobotIdentityType = "RobotIdentityCredential"
)

// HardwareRootOfTrust is a hardware-resident key that attests the robot's
// software identity key. A TPM or secure-element backend satisfies it.
type HardwareRootOfTrust interface {
	Kind() string
	PublicKeyRaw() []byte
	Sign(data []byte) []byte
	PublicKeyMultibase() (string, error)
}

// SoftwareRootOfTrust is the reference root backed by a local Ed25519 key. It
// stands in for a TPM or secure element in development and tests. NOT a hardware
// root: a real deployment MUST use a hardware-backed implementation.
type SoftwareRootOfTrust struct {
	priv ed25519.PrivateKey
	kind string
}

// NewSoftwareRoot builds a SoftwareRootOfTrust. A nil seed generates a fresh
// key; a non-nil seed must be 32 bytes. An empty kind defaults to "Software".
func NewSoftwareRoot(seed []byte, kind string) (*SoftwareRootOfTrust, error) {
	if kind == "" {
		kind = "Software"
	}
	var priv ed25519.PrivateKey
	if seed != nil {
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("robotics: Ed25519 seed must be 32 bytes")
		}
		priv = ed25519.NewKeyFromSeed(seed)
	} else {
		_, p, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		priv = p
	}
	return &SoftwareRootOfTrust{priv: priv, kind: kind}, nil
}

func (r *SoftwareRootOfTrust) Kind() string            { return r.kind }
func (r *SoftwareRootOfTrust) PublicKeyRaw() []byte    { return r.priv.Public().(ed25519.PublicKey) }
func (r *SoftwareRootOfTrust) Sign(data []byte) []byte { return ed25519.Sign(r.priv, data) }
func (r *SoftwareRootOfTrust) PublicKeyMultibase() (string, error) {
	return signer.EncodeEd25519Public(r.PublicKeyRaw())
}

func mb64(b []byte) string {
	return "u" + base64.RawURLEncoding.EncodeToString(b)
}

func unmb64(s string) ([]byte, error) {
	if len(s) == 0 || s[0] != 'u' {
		return nil, errors.New("robotics: expected multibase 'u' prefix")
	}
	return base64.RawURLEncoding.DecodeString(s[1:])
}

// bindingBytes returns the canonical bytes the hardware root signs to bind the
// identity key.
func bindingBytes(robotDID, robotKeyMultibase string) ([]byte, error) {
	return signer.Canonicalize(map[string]any{"key": robotKeyMultibase, "robotDid": robotDID})
}

func iso(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// MintOptions configures MintRobotIdentity.
type MintOptions struct {
	Make         string
	Model        string
	Serial       string
	Owner        string           // optional; "" omits the field
	Lifecycle    []map[string]any // optional; nil uses a default "commissioned" entry
	ValidSeconds int              // 0 omits validUntil
	ValidFrom    time.Time        // zero uses now
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// MintRobotIdentity mints a hardware-attested RobotIdentityCredential. The robot
// self-issues with its Vouch key (robotSigner); the hardware root signs a
// binding over the robot DID and key, embedded as hardwareRoot.attestation.
func MintRobotIdentity(robotSigner *signer.Signer, root HardwareRootOfTrust, opts MintOptions) (map[string]any, error) {
	robotDID := robotSigner.DID()
	robotKeyMB, err := robotSigner.PublicKeyMultikey()
	if err != nil {
		return nil, err
	}
	// The hardware root is the host's: it signs the binding here.
	binding, err := bindingBytes(robotDID, robotKeyMB)
	if err != nil {
		return nil, err
	}
	rootMB, err := root.PublicKeyMultibase()
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"robotDid": robotDID, "make": opts.Make, "model": opts.Model, "serial": opts.Serial,
		"owner": optStr(opts.Owner), "rootKind": root.Kind(), "rootPublicMultibase": rootMB,
		"attestation": mb64(root.Sign(binding)),
	}
	if opts.Lifecycle != nil {
		p["lifecycle"] = anyMaps(opts.Lifecycle)
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robotSigner, "mint_robot_identity", withParams(p), opts.PostQuantum)
}

// VerifyRobotIdentityOptions configures VerifyRobotIdentity. HardwareRootKey,
// when non-nil, pins the hardware-root key. MldsaPublicKey (a sign.PublicKey,
// raw bytes or a Multikey string) is the robot's ML-DSA public key; it joins
// robotKeys.MLDSAKeys for the robot's DID. A zero Now uses the host clock.
type VerifyRobotIdentityOptions struct {
	HardwareRootKey ed25519.PublicKey
	MldsaPublicKey  any
	Now             time.Time
}

// VerifyRobotIdentity verifies a RobotIdentityCredential: the proof bound to
// the robot as issuer (which must also be credentialSubject.id), validFrom
// present and the window current, AND the hardware-root attestation binding
// the robot key to the hardware. robotKeys is a {robot DID: key} source (or,
// for a did:key robot, the bare key). By default the identity needs both
// proofs, with the robot's ML-DSA key in robotKeys.MLDSAKeys or
// opts.MldsaPublicKey (see Keys.RequirePostQuantum). Returns
// (ok, credentialSubject).
func VerifyRobotIdentity(cred map[string]any, robotKeys Keys, opts VerifyRobotIdentityOptions) (bool, map[string]any) {
	if cred == nil {
		return false, nil
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if opts.MldsaPublicKey != nil {
		ml, ok := mldsaMultikey(opts.MldsaPublicKey)
		if !ok {
			return false, nil
		}
		known := map[string]sign.PublicKey{}
		for did, key := range robotKeys.MLDSAKeys {
			known[did] = key
		}
		known[IssuerID(cred["issuer"])] = ml
		robotKeys.MLDSAKeys = known
	}
	req, ok := singleKey(cred, robotKeys, "robotPub")
	if !ok {
		return false, nil
	}
	if opts.HardwareRootKey != nil {
		mb, err := signer.EncodeEd25519Public(opts.HardwareRootKey)
		if err != nil {
			return false, nil
		}
		req["hardwareRootMb"] = mb
	}
	return verifiedSubject("verify_robot_identity", with(req, "credential", cred, "now", nowArg(now)), cred)
}

// mldsaMultikey reads an ML-DSA public key given as a sign.PublicKey, raw
// bytes or a Multikey string.
func mldsaMultikey(key any) (sign.PublicKey, bool) {
	switch v := key.(type) {
	case sign.PublicKey:
		return v, v != nil
	case []byte:
		pub, err := signer.ParseMLDSAPublicKey(v)
		return pub, err == nil
	case string:
		_, raw, err := signer.MultikeyDecode(v)
		if err != nil {
			return nil, false
		}
		pub, err := signer.ParseMLDSAPublicKey(raw)
		return pub, err == nil
	}
	return nil, false
}

func hasType(field any, want string) bool {
	switch v := field.(type) {
	case string:
		return v == want
	case []any:
		for _, t := range v {
			if s, ok := t.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if s == want {
				return true
			}
		}
	}
	return false
}
