package signer

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// AuditTrail is a file where each line is chained to the one before, so a
// changed or missing line shows. Programs in every language can share one
// trail. It is safe to use from more than one goroutine.
type AuditTrail struct {
	path   string
	mu     sync.Mutex
	file   string
	state  map[string]any
	proven int64
}

// AuditEntry is one thing to record. Timestamp is now when left empty.
type AuditEntry struct {
	Action    string
	Actor     string
	Resource  string
	Decision  string
	Metadata  map[string]any
	Timestamp string
}

func headParams(path, signedHead, publicKey string, options ...RecordChecking) map[string]any {
	params := map[string]any{"path": path}
	if key := mldsaKey(given(options).MLDSAPublicKey); key != nil {
		params["mldsaPublicKey"] = key
	}
	if signedHead != "" {
		params["signedHead"] = signedHead
		params["requirePostQuantum"] = pqdefault.Resolve(given(options).RequirePostQuantum)
	}
	if publicKey != "" {
		params["publicKey"] = publicKey
	}
	return params
}

// OpenAuditTrail opens a trail (a missing file is a new one) and checks every
// line. With a signed head and its signer's key (both "" for none), the file
// must hold at least what the head covers. The head carries both signatures,
// so give the signer's ML-DSA key in options.
func OpenAuditTrail(path, signedHead, publicKey string, options ...RecordChecking) (*AuditTrail, error) {
	got, err := trailRule("open", headParams(path, signedHead, publicKey, options...))
	if err != nil {
		return nil, err
	}
	file, _ := got["file"].(string)
	state, _ := got["state"].(map[string]any)
	trail := &AuditTrail{path: path, file: file, state: state}
	if proven, err := json.Number(toText(got["provenCount"])).Int64(); err == nil {
		trail.proven = proven
	}
	return trail, nil
}

func toText(value any) string {
	text, _ := json.Marshal(value)
	return string(text)
}

// State is where the chain stands: {"count", "head"}.
func (t *AuditTrail) State() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

// ProvenCount is how many entries the signed head given at open covers.
func (t *AuditTrail) ProvenCount() int64 { return t.proven }

// Append writes one entry and returns {"line", "entryHash", "state"}. An entry
// that is refused (a whole number past 64 bits, say) writes nothing.
func (t *AuditTrail) Append(entry AuditEntry) (map[string]any, error) {
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	record := map[string]any{"action": entry.Action, "timestamp": entry.Timestamp}
	for name, value := range map[string]string{"actor": entry.Actor, "resource": entry.Resource, "decision": entry.Decision} {
		if value != "" {
			record[name] = value
		}
	}
	if entry.Metadata != nil {
		record["metadata"] = entry.Metadata
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	got, err := trailRule("append", map[string]any{"file": t.file, "entry": record})
	if err != nil {
		return nil, err
	}
	t.file, _ = got["file"].(string)
	t.state, _ = got["state"].(map[string]any)
	delete(got, "file")
	return got, nil
}

// Verify reads the file and checks every line now.
func (t *AuditTrail) Verify(signedHead, publicKey string, options ...RecordChecking) (map[string]any, error) {
	return ReadAuditTrail(t.path, signedHead, publicKey, options...)
}

// SignedHead signs where the chain stands: keep it apart from the trail, so a
// trail that was cut short shows.
func (t *AuditTrail) SignedHead(signer map[string]any) (map[string]any, error) {
	return accountabilityRule("signedHead", map[string]any{"state": t.State(), "signer": signer})
}

// SignedExport is the whole trail as one signed document.
func (t *AuditTrail) SignedExport(signer map[string]any) (map[string]any, error) {
	got, err := t.Verify("", "")
	if err != nil {
		return nil, err
	}
	text, ok := got["text"].(string)
	if !ok {
		return nil, errors.New("the trail does not read, so it is not exported")
	}
	return accountabilityRule("signedExport", map[string]any{"text": text, "signer": signer})
}

// ReadAuditTrail checks a trail you did not write.
func ReadAuditTrail(path, signedHead, publicKey string, options ...RecordChecking) (map[string]any, error) {
	return trailRule("read", headParams(path, signedHead, publicKey, options...))
}

// TruncateTornTail cuts off a last line that a crash left half written.
func TruncateTornTail(path string) (map[string]any, error) {
	return trailRule("truncateTornTail", map[string]any{"path": path})
}
