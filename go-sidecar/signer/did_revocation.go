// DID revocation: a store of the host's own, and the list a domain publishes at
// /.well-known/did-revocations.json. The Python reference is
// vouch.status.registry. A guard asks one with WithGuardRevocationRegistry.
//
// This package makes no network request by itself: the host passes the function
// that fetches a list, as it does for DID documents and status lists.

package signer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// ErrRevocationUnavailable is a revocation status nobody could establish: a
// store or a fetch failed, or a published list is malformed. Refuse the DID.
var ErrRevocationUnavailable = errors.New("vouch: revocation status unavailable")

// ErrNoRevocationList is what a RevocationListFetcher returns for a 404: the
// domain publishes no list.
var ErrNoRevocationList = errors.New("vouch: the domain publishes no revocation list")

// RevocationRecord is one revoked DID.
type RevocationRecord struct {
	DID string `json:"did"`
	// RevokedAt is in seconds since 1970.
	RevokedAt int64   `json:"revoked_at"`
	Reason    string  `json:"reason"`
	RevokedBy *string `json:"revoked_by"`
	// EffectiveFrom, when set, is the second from which it counts.
	EffectiveFrom *int64 `json:"effective_from"`
}

// InEffect reports whether the record counts at now.
func (r RevocationRecord) InEffect(now time.Time) bool {
	return r.EffectiveFrom == nil || now.Unix() >= *r.EffectiveFrom
}

// RevocationStore keeps the host's own revocations. IsRevoked returns an error
// when it cannot answer: it never answers "not revoked" because it failed.
type RevocationStore interface {
	AddRevocation(ctx context.Context, record RevocationRecord) error
	IsRevoked(ctx context.Context, did string) (bool, error)
	GetRevocation(ctx context.Context, did string) (*RevocationRecord, error)
	ListRevocations(ctx context.Context) ([]RevocationRecord, error)
	RemoveRevocation(ctx context.Context, did string) (bool, error)
}

// MemoryRevocationStore keeps revocations in this process.
type MemoryRevocationStore struct {
	lock    sync.Mutex
	records map[string]RevocationRecord
	order   []string
}

// NewMemoryRevocationStore is an empty store.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{records: map[string]RevocationRecord{}}
}

// AddRevocation records a revocation.
func (m *MemoryRevocationStore) AddRevocation(_ context.Context, record RevocationRecord) error {
	m.lock.Lock()
	defer m.lock.Unlock()
	if _, there := m.records[record.DID]; !there {
		m.order = append(m.order, record.DID)
	}
	m.records[record.DID] = record
	return nil
}

// IsRevoked reports whether did is revoked now.
func (m *MemoryRevocationStore) IsRevoked(ctx context.Context, did string) (bool, error) {
	record, _ := m.GetRevocation(ctx, did)
	return record != nil && record.InEffect(time.Now()), nil
}

// GetRevocation is the record of did, or nil.
func (m *MemoryRevocationStore) GetRevocation(_ context.Context, did string) (*RevocationRecord, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if record, there := m.records[did]; there {
		return &record, nil
	}
	return nil, nil
}

// ListRevocations are all the records, oldest first.
func (m *MemoryRevocationStore) ListRevocations(context.Context) ([]RevocationRecord, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	out := make([]RevocationRecord, 0, len(m.order))
	for _, did := range m.order {
		out = append(out, m.records[did])
	}
	return out, nil
}

// RemoveRevocation reinstates did, and reports whether it was revoked.
func (m *MemoryRevocationStore) RemoveRevocation(_ context.Context, did string) (bool, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if _, there := m.records[did]; !there {
		return false, nil
	}
	delete(m.records, did)
	for i, each := range m.order {
		if each == did {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	return true, nil
}

// -- the published list -------------------------------------------------------

const (
	maxRevocationListBytes = 1024 * 1024
	maxRevocationNesting   = 64
	maxCachedDomains       = 1024
	revocationFetchTimeout = 10 * time.Second
)

// RevocationListFetcher returns the body at url, which is
// https://{host}[:{port}]/.well-known/did-revocations.json, and
// ErrNoRevocationList for a 404. Any other failure is an error. It keeps the
// rules every fetch here keeps: HTTPS only, no redirects, public addresses
// only, the deadline of ctx, and no more than maxBytes read.
type RevocationListFetcher func(ctx context.Context, url string, maxBytes int) ([]byte, error)

// HTTPRevocationStore asks the domain of a did:web or did:webvh DID. A list is
// kept per domain for CacheTTL, failures are never kept, and checks for one
// domain that arrive during a fetch wait for that one fetch.
type HTTPRevocationStore struct {
	// CacheTTL is how long a fetched list is used again. 0 is 300 seconds; a
	// negative value keeps none.
	CacheTTL time.Duration

	fetch    RevocationListFetcher
	now      func() time.Time
	lock     sync.Mutex
	cache    map[string]cachedList
	inflight map[string]*listFetch
}

type cachedList struct {
	records []RevocationRecord
	at      time.Time
}

type listFetch struct {
	done    chan struct{}
	records []RevocationRecord
	err     error
}

// NewHTTPRevocationStore reads published lists with fetch.
func NewHTTPRevocationStore(fetch RevocationListFetcher) *HTTPRevocationStore {
	return &HTTPRevocationStore{
		fetch: fetch, now: time.Now, cache: map[string]cachedList{}, inflight: map[string]*listFetch{},
	}
}

// revocationListURL is where the domain of did publishes its list, or "" when
// no domain stands behind the DID. A did:web or did:webvh that is not well
// formed is an error.
func revocationListURL(did string) (string, error) {
	var authority string
	switch {
	case IsDIDWebVH(did):
		parsed, err := ParseDIDWebVH(did)
		if err != nil {
			return "", fmt.Errorf("%w: not a well-formed did:webvh identifier", ErrRevocationUnavailable)
		}
		authority = parsed.Host
		if parsed.Port != 0 {
			authority += ":" + strconv.Itoa(parsed.Port)
		}
	case strings.HasPrefix(did, didWebPrefix):
		document, err := DIDWebDocumentURL(did)
		var parsed *neturl.URL
		if err == nil {
			parsed, err = neturl.Parse(document)
		}
		if err != nil {
			return "", fmt.Errorf("%w: not a well-formed did:web identifier", ErrRevocationUnavailable)
		}
		authority = parsed.Host
	default:
		return "", nil
	}
	return "https://" + authority + "/.well-known/did-revocations.json", nil
}

// IsRevoked reports whether the domain of did lists it. false for a DID of
// another method, which no domain stands behind.
func (h *HTTPRevocationStore) IsRevoked(ctx context.Context, did string) (bool, error) {
	url, err := revocationListURL(did)
	if err != nil || url == "" {
		return false, err
	}
	records, err := h.records(ctx, url)
	if err != nil {
		return false, err
	}
	now := h.now()
	for _, record := range records {
		if record.DID == did && record.InEffect(now) {
			return true, nil
		}
	}
	return false, nil
}

func (h *HTTPRevocationStore) records(ctx context.Context, url string) ([]RevocationRecord, error) {
	ttl := h.CacheTTL
	if ttl == 0 {
		ttl = 300 * time.Second
	}
	h.lock.Lock()
	if kept, there := h.cache[url]; there && time.Since(kept.at) < ttl {
		h.lock.Unlock()
		return kept.records, nil
	}
	shared, running := h.inflight[url]
	if !running {
		shared = &listFetch{done: make(chan struct{})}
		h.inflight[url] = shared
		// Not the caller's ctx: others may be waiting for this one fetch.
		go h.fetchInto(url, shared)
	}
	h.lock.Unlock()
	select {
	case <-shared.done:
		return shared.records, shared.err
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: the list did not arrive in time", ErrRevocationUnavailable)
	}
}

func (h *HTTPRevocationStore) fetchInto(url string, shared *listFetch) {
	ctx, cancel := context.WithTimeout(context.Background(), revocationFetchTimeout)
	defer cancel()
	defer close(shared.done)
	func() {
		defer func() {
			if r := recover(); r != nil {
				shared.err = fmt.Errorf("%w: the list could not be fetched", ErrRevocationUnavailable)
			}
		}()
		if h.fetch == nil {
			shared.err = fmt.Errorf("%w: nothing fetches lists here", ErrRevocationUnavailable)
			return
		}
		body, err := h.fetch(ctx, url, maxRevocationListBytes)
		switch {
		case errors.Is(err, ErrNoRevocationList):
		case err != nil:
			shared.err = fmt.Errorf("%w: the list could not be fetched", ErrRevocationUnavailable)
		default:
			shared.records, shared.err = readRevocationList(body)
		}
	}()
	h.lock.Lock()
	defer h.lock.Unlock()
	delete(h.inflight, url)
	if shared.err != nil {
		return
	}
	if _, there := h.cache[url]; !there && len(h.cache) >= maxCachedDomains {
		oldest, at := "", time.Time{}
		for each, kept := range h.cache {
			if oldest == "" || kept.at.Before(at) {
				oldest, at = each, kept.at
			}
		}
		delete(h.cache, oldest)
	}
	h.cache[url] = cachedList{shared.records, time.Now()}
}

// readRevocationList reads a published list. One record that is not so, a
// member that is there twice, or a number JSON does not have, and the whole list
// says nothing: it may be the one that matters.
func readRevocationList(body []byte) ([]RevocationRecord, error) {
	malformed := func(why string) ([]RevocationRecord, error) {
		return nil, fmt.Errorf("%w: the list is malformed: %s", ErrRevocationUnavailable, why)
	}
	if len(body) > maxRevocationListBytes {
		return malformed("it is larger than 1 MiB")
	}
	found := pyjson.Check(body, pyjson.Options{MaxDepth: maxRevocationNesting})
	if found != pyjson.None && found != pyjson.NotUnicode {
		return malformed("it is not a JSON object, or it names a member twice")
	}
	var list map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	if err := decoder.Decode(&list); err != nil {
		return malformed("it is not valid JSON")
	}
	entries, ok := list["revocations"].([]any)
	if !ok {
		return malformed("it must be an object with a revocations array")
	}
	records := make([]RevocationRecord, 0, len(entries))
	for _, entry := range entries {
		item, ok := entry.(map[string]any)
		if !ok {
			return malformed("a record is a JSON object")
		}
		var record RevocationRecord
		var isDID, isReason, isTime bool
		record.DID, isDID = item["did"].(string)
		record.Reason, isReason = item["reason"].(string)
		record.RevokedAt, isTime = wholeSeconds(item["revoked_at"])
		if !isDID || record.DID == "" || !isReason || !isTime {
			return malformed("a record needs did, reason and revoked_at")
		}
		if by := item["revoked_by"]; by != nil {
			text, ok := by.(string)
			if !ok {
				return malformed("revoked_by must be a string")
			}
			record.RevokedBy = &text
		}
		if from := item["effective_from"]; from != nil {
			seconds, ok := wholeSeconds(from)
			if !ok {
				return malformed("effective_from must be an integer")
			}
			record.EffectiveFrom = &seconds
		}
		records = append(records, record)
	}
	return records, nil
}

// wholeSeconds is a JSON whole number. One past 64 bits is held at the end of
// the range, which compares with any time as the number itself does.
func wholeSeconds(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	whole, ok := new(big.Int).SetString(string(number), 10)
	if !ok {
		return 0, false
	}
	if !whole.IsInt64() {
		if whole.Sign() < 0 {
			return math.MinInt64, true
		}
		return math.MaxInt64, true
	}
	return whole.Int64(), true
}

// -- the registry -------------------------------------------------------------

// RevocationRegistry is a store of the host's own and, when given, the list
// each DID's domain publishes. A yes from either is enough; an error from either
// means nobody knows.
type RevocationRegistry struct {
	store  RevocationStore
	domain RevocationChecker
}

// NewRevocationRegistry puts the two together. A nil store is a new
// MemoryRevocationStore. A nil domain asks no domain: pass
// NewHTTPRevocationStore(fetch) to ask.
func NewRevocationRegistry(store RevocationStore, domain RevocationChecker) *RevocationRegistry {
	if store == nil {
		store = NewMemoryRevocationStore()
	}
	return &RevocationRegistry{store, domain}
}

// Revoke records that did is revoked. effectiveFrom, when not zero, is the
// moment from which it counts.
func (r *RevocationRegistry) Revoke(ctx context.Context, did, reason, revokedBy string, effectiveFrom time.Time) (RevocationRecord, error) {
	record := RevocationRecord{DID: did, RevokedAt: time.Now().Unix(), Reason: reason}
	if revokedBy != "" {
		record.RevokedBy = &revokedBy
	}
	if !effectiveFrom.IsZero() {
		from := effectiveFrom.Unix()
		record.EffectiveFrom = &from
	}
	return record, r.store.AddRevocation(ctx, record)
}

// IsRevoked reports whether the store or the DID's domain says did is revoked.
func (r *RevocationRegistry) IsRevoked(ctx context.Context, did string) (bool, error) {
	revoked, err := r.store.IsRevoked(ctx, did)
	if err != nil || revoked || r.domain == nil {
		return revoked && err == nil, err
	}
	return r.domain.IsRevoked(ctx, did)
}

// GetRevocation is the record of did in the store, else the one a domain's list
// already read holds, or nil.
func (r *RevocationRegistry) GetRevocation(ctx context.Context, did string) (*RevocationRecord, error) {
	record, err := r.store.GetRevocation(ctx, did)
	if err != nil || record != nil {
		return record, err
	}
	if h, ok := r.domain.(*HTTPRevocationStore); ok {
		url, err := revocationListURL(did)
		if err != nil {
			return nil, nil
		}
		h.lock.Lock()
		defer h.lock.Unlock()
		for _, each := range h.cache[url].records {
			if each.DID == did {
				return &each, nil
			}
		}
	}
	return nil, nil
}

// Reinstate removes a revocation from the store, and reports whether it was
// there.
func (r *RevocationRegistry) Reinstate(ctx context.Context, did string) (bool, error) {
	return r.store.RemoveRevocation(ctx, did)
}

// ListLocalRevocations are the store's records.
func (r *RevocationRegistry) ListLocalRevocations(ctx context.Context) ([]RevocationRecord, error) {
	return r.store.ListRevocations(ctx)
}

// ExportForWellKnown is the store's records as the JSON a domain publishes at
// /.well-known/did-revocations.json.
func (r *RevocationRegistry) ExportForWellKnown(ctx context.Context) ([]byte, error) {
	records, err := r.store.ListRevocations(ctx)
	if err != nil {
		return nil, err
	}
	if records == nil {
		records = []RevocationRecord{}
	}
	return json.Marshal(map[string]any{"revocations": records, "updated_at": time.Now().Unix()})
}
