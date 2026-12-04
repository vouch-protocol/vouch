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
	"encoding/json"
	"strings"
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
}

// BuildPassport builds a signed RobotPassport credential (issued by the robot or
// an authority).
func BuildPassport(s *signer.Signer, opts BuildPassportOptions) (map[string]any, error) {
	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	status := opts.Status
	if status == "" {
		status = StatusActive
	}
	subject := map[string]any{
		"id":                opts.RobotDID,
		"make":              opts.Make,
		"model":             opts.Model,
		"owner":             opts.Owner,
		"authorizedActions": strsToAny(opts.AuthorizedActions),
		"status":            status,
	}
	if opts.Certification != "" {
		subject["certification"] = opts.Certification
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotPassportType},
		"issuer":            s.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return s.AttachProof(cred)
}

// EncodePassport encodes a passport into a compact vouch-passport: URI for a QR
// or NFC tag.
func EncodePassport(passport map[string]any) (string, error) {
	canon, err := signer.Canonicalize(passport)
	if err != nil {
		return "", err
	}
	return PassportURIScheme + mb64(canon), nil
}

// DecodePassport decodes a vouch-passport: URI back into the passport credential.
func DecodePassport(uri string) (map[string]any, error) {
	if !strings.HasPrefix(uri, PassportURIScheme) {
		return nil, &PassportError{"not a " + PassportURIScheme + " URI"}
	}
	body := uri[len(PassportURIScheme):]
	if len(body) > 2*MaxCredentialBytes {
		return nil, &PassportError{"passport URI too large"}
	}
	raw, err := unmb64(body)
	if err != nil {
		return nil, &PassportError{"expected multibase 'u' payload"}
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &PassportError{"passport decode failed: " + err.Error()}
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
	r := VerifyRoboticsCredential(passport, keys, RobotPassportType, VerifyOptions{
		Window: WindowFromRequired, Now: opts.Now, TrustedIssuers: opts.TrustedIssuers,
	})
	if !r.OK {
		return false, nil
	}
	s := r.Subject
	actions := []string{}
	if raw, present := s["authorizedActions"]; present {
		list, ok := strictStrSlice(raw)
		if !ok {
			return false, nil
		}
		actions = list
	}
	robot, _ := s["id"].(string)
	mk, _ := s["make"].(string)
	model, _ := s["model"].(string)
	owner, _ := s["owner"].(string)
	cert, _ := s["certification"].(string)
	status, _ := s["status"].(string)
	return true, &PassportSummary{
		Robot:             robot,
		Make:              mk,
		Model:             model,
		Owner:             owner,
		AuthorizedActions: actions,
		Certification:     cert,
		Status:            status,
		Issuer:            r.Issuer,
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
