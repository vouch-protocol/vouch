// Scannable robot passport (Phase 5.6), Go.
//
// Mirrors vouch/robotics/passport.py and the TypeScript SDK. A compact, signed
// RobotPassport that anyone can scan (QR or NFC) to check a robot's owner,
// authorized actions, certification, and current standing, offline. The QR/NFC
// payload is a vouch-passport: URI carrying the multibase JCS bytes of the
// credential, so an offline reader verifies the signature with no network call.
// The URI encoding is deterministic, so a passport encoded by any language
// decodes and verifies in the others.
package robotics

import (
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Passport constants.
const (
	RobotPassportType    = "RobotPassport"
	PassportURIScheme    = "vouch-passport:"
	StatusActive         = "active"
	StatusSuspended      = "suspended"
	StatusDecommissioned = "decommissioned"
)

// PassportError is returned for malformed passport URIs.
type PassportError struct{ Msg string }

func (e *PassportError) Error() string { return e.Msg }

// BuildPassportOptions configures BuildPassport.
type BuildPassportOptions struct {
	RobotDID          string
	Make              string
	Model             string
	Owner             string
	AuthorizedActions []string
	Certification     string // "" omits the field
	Status            string // "" defaults to active
	ValidSeconds      int    // 0 omits validUntil
	ValidFrom         time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildPassport builds a signed RobotPassport credential (issued by the robot or
// an authority).
func BuildPassport(s *signer.Signer, opts BuildPassportOptions) (map[string]any, error) {
	p := map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "make": opts.Make, "model": opts.Model,
		"owner": opts.Owner, "authorizedActions": strsToAny(opts.AuthorizedActions),
		"certification": optStr(opts.Certification), "status": optStr(opts.Status),
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_passport", withParams(p), opts.PostQuantum)
}

// EncodePassport encodes a passport into a compact vouch-passport: URI for a QR
// or NFC tag.
func EncodePassport(passport map[string]any) (string, error) {
	return rcallString("encode_passport", map[string]any{"passport": jsonOrEmpty(passport)})
}

// DecodePassport decodes a vouch-passport: URI back into the passport credential.
func DecodePassport(uri string) (map[string]any, error) {
	v, err := rcallPlain("decode_passport", map[string]any{"uri": uri})
	if err != nil {
		return nil, &PassportError{err.Error()}
	}
	p, ok := v.(map[string]any)
	if !ok {
		return nil, &PassportError{"passport decode failed: not an object"}
	}
	return p, nil
}

// PassportSummary is the human-readable result of a successful verification.
type PassportSummary struct {
	Robot             string
	Make              string
	Model             string
	Owner             string
	AuthorizedActions []string
	Certification     string
	Status            string
	// Issuer is the verified issuer DID.
	Issuer string
}

// VerifyPassportOptions configures VerifyPassport. A non-nil TrustedIssuers
// requires the issuer to be in it; a zero Now uses the host clock.
type VerifyPassportOptions struct {
	TrustedIssuers map[string]bool
	Now            time.Time
}

// VerifyPassport verifies a passport: the proof bound to the issuer (keys is a
// {did: key} source, or the bare key of a did:key issuer), validFrom present
// and the window current (strict times), and authorizedActions, when present,
// a list of strings. A suspended or decommissioned status still verifies but
// is surfaced in the summary so a scanner can refuse cooperation.
func VerifyPassport(passport map[string]any, keys Keys, opts VerifyPassportOptions) (bool, *PassportSummary) {
	if passport == nil {
		return false, nil
	}
	if keys.Pinned != "" && IssuerID(passport["issuer"]) != keys.Pinned {
		return false, nil
	}
	res, err := rcallObject("verify_passport_summary", withRule(map[string]any{"now": nowArg(opts.Now), "params": map[string]any{
		"passport": passport, "publicKeys": keyMap(keys, passport), "trustedIssuers": setList(opts.TrustedIssuers),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	sum, _ := res["summary"].(map[string]any)
	str := func(k string) string { v, _ := sum[k].(string); return v }
	actions := toStrSlice(sum["authorizedActions"])
	if actions == nil {
		actions = []string{}
	}
	return true, &PassportSummary{
		Robot:             str("robot"),
		Make:              str("make"),
		Model:             str("model"),
		Owner:             str("owner"),
		AuthorizedActions: actions,
		Certification:     str("certification"),
		Status:            str("status"),
		Issuer:            str("issuer"),
	}
}

// VerifyPassportURI decodes a vouch-passport: URI and verifies it. Returns
// (false, nil) if the URI is malformed.
func VerifyPassportURI(uri string, keys Keys, opts VerifyPassportOptions) (bool, *PassportSummary) {
	p, err := DecodePassport(uri)
	if err != nil {
		return false, nil
	}
	return VerifyPassport(p, keys, opts)
}
