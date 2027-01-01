package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Grant epochs: a grant ends when its delegate's authority epoch moves on
// (vouch/guard/_epochs.py is the reference).
//
// A grant may record the authority epoch its delegate held when it was
// issued, as intent.delegateeEpoch: a whole number from 0 to 2^53 - 1. A
// guard given an epoch source (WithGuardEpochs) accepts a delegated call only
// when the grant that delegates to the caller records an epoch equal to the
// one the source knows for the caller, and every earlier grant that records
// one equals the one it knows for that grant's delegate. Strict equality: a
// grant behind the known epoch has ended, and one ahead of it is refused
// until the guard learns the new epoch. A missing or malformed epoch, an
// unknown delegate and a source that cannot answer are refused too, before
// anything is marked used. The Go guard has no authority source, so the
// check is on only when an epoch source is given.

// GrantEpochKey is where a grant records its delegate's authority epoch:
// intent.delegateeEpoch.
const GrantEpochKey = "delegateeEpoch"

// MaxGrantEpoch is the largest epoch, held exactly by every JSON reader.
const MaxGrantEpoch int64 = 1<<53 - 1

// grantEpochAhead is the note for a grant ahead of the epoch the guard knows.
const grantEpochAhead = "grant_epoch_ahead"

// GuardEpochSource answers the epoch a guard knows for a DID: known false
// when it knows none, an error when it cannot answer.
type GuardEpochSource interface {
	Epoch(did string) (epoch int64, known bool, err error)
}

// WithGuardEpochs checks grant epochs against source on every tier.
func WithGuardEpochs(source GuardEpochSource) GuardOption {
	return func(g *Guard) { g.epochs = source }
}

// grantEpochValue reads an epoch: a whole number from 0 to 2^53 - 1 (3.0
// reads as 3, as it does for every JSON reader).
func grantEpochValue(value any) (int64, bool) {
	var f float64
	switch v := value.(type) {
	case float64:
		f = v
	case json.Number:
		if n, err := strconv.ParseInt(string(v), 10, 64); err == nil {
			return n, n >= 0 && n <= MaxGrantEpoch
		}
		parsed, err := strconv.ParseFloat(string(v), 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	case int:
		return int64(v), v >= 0 && int64(v) <= MaxGrantEpoch
	case int64:
		return v, v >= 0 && v <= MaxGrantEpoch
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < 0 || f > float64(MaxGrantEpoch) {
		return 0, false
	}
	return int64(f), true
}

func grantEpochNote(code string, parts ...string) string {
	if len(parts) == 0 {
		return code
	}
	return code + ":" + strings.Join(parts, ",")
}

func errorTypeName(err error) string {
	name := fmt.Sprintf("%T", err)
	name = strings.TrimLeft(name, "*")
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// grantEpochRefusal is "" when every grant's recorded epoch holds, else the
// refusal note. links are the verified chain, root first; the last grant is
// checked first and must record an epoch, an earlier one is checked when it
// records one, and its note names it (link=<index>).
func grantEpochRefusal(links []DelegationLink, source GuardEpochSource) string {
	last := len(links) - 1
	for index := last; index >= 0; index-- {
		var where []string
		if index != last {
			where = []string{fmt.Sprintf("link=%d", index)}
		}
		raw, present := links[index].Intent[GrantEpochKey]
		if !present {
			if index == last {
				return "grant_epoch_missing"
			}
			continue
		}
		recorded, ok := grantEpochValue(raw)
		if !ok {
			return grantEpochNote("grant_epoch_malformed", where...)
		}
		subject := links[index].Subject
		if subject == "" {
			return grantEpochNote("authority_epoch_unknown", where...)
		}
		current, known, err := source.Epoch(subject)
		if err != nil {
			return grantEpochNote("epoch_source_failed", append(where, errorTypeName(err))...)
		}
		if !known || current < 0 || current > MaxGrantEpoch {
			return grantEpochNote("authority_epoch_unknown", where...)
		}
		state := fmt.Sprintf("grant=%d", recorded)
		now := fmt.Sprintf("current=%d", current)
		if recorded < current {
			return grantEpochNote("grant_epoch_stale", append(where, state, now)...)
		}
		if recorded > current {
			return grantEpochNote(grantEpochAhead, append(where, state, now)...)
		}
	}
	return ""
}

// epochsThatCount is source without what an authority on this server's own
// revoked list said. A source the host wrote answers for itself, also one
// that has an AuthorityEpochs in it.
func epochsThatCount(source GuardEpochSource, listed revokedReading) GuardEpochSource {
	if from, ok := source.(sourceEpochs); ok {
		return sourceEpochs{authorityThatCounts(from.source, listed)}
	}
	epochs, ours := source.(*AuthorityEpochs)
	if !ours || !listed.there {
		return source
	}
	return epochsWithout{epochs, func(did string) bool {
		return listed.names(map[string]any{"issuer": did})
	}}
}

// AuthorityEpochs is a reference epoch source, kept in memory: the highest
// epoch verified for each DID, from the AuthorityStates its trusted
// authorities publish. Give it to a guard with WithGuardAuthority (or
// WithGuardEpochs, for grant epochs alone). To end a
// delegate's grants, the authority signs the delegate's next state and
// publishes it to every guard before it issues any grant under the new epoch.
// What an authority on the guard's revoked list published does not count
// there.
type AuthorityEpochs struct {
	mu      sync.Mutex
	trusted map[string]ed25519.PublicKey
	highest map[string]map[string]int64 // subject, authority: the highest it said
	states  map[string]map[string]any   // digest: a state that verified
	now     func() time.Time

	checking AuthorityChecking
}

// NewAuthorityEpochs keeps the epochs trusted ({authority DID: key})
// authorities publish. It refuses an empty map. A state carries both
// signatures, so give the authorities' ML-DSA keys in options.
func NewAuthorityEpochs(trusted map[string]ed25519.PublicKey, options ...AuthorityChecking) (*AuthorityEpochs, error) {
	keys, err := TrustedAuthorityKeys(trusted, nil)
	if err != nil {
		return nil, err
	}
	return &AuthorityEpochs{trusted: keys, highest: map[string]map[string]int64{}, states: map[string]map[string]any{}, now: time.Now, checking: given(options)}, nil
}

// Publish verifies state under a trusted authority and keeps it. It returns
// the subject's highest epoch, which never goes down.
func (a *AuthorityEpochs) Publish(state map[string]any) (int64, error) {
	passport, err := VerifyAuthorityStateBound(state, AuthorityBinding{Trusted: a.trusted, AuthorityChecking: a.checking}, formatProtocolTime(a.now()), 30)
	if err != nil {
		return 0, err
	}
	if passport == nil {
		return 0, errors.New("the authority state does not verify under a trusted authority")
	}
	digest, err := AuthorityStateDigest(state)
	if err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.states[digest] = state
	said := a.highest[passport.SubjectDID]
	if said == nil {
		said = map[string]int64{}
		a.highest[passport.SubjectDID] = said
	}
	if current, seen := said[passport.IssuerDID]; !seen || passport.AuthorityEpoch > current {
		said[passport.IssuerDID] = passport.AuthorityEpoch
	}
	highest, _ := highestEpoch(said, nil)
	return highest, nil
}

func highestEpoch(said map[string]int64, isRevoked func(did string) bool) (highest int64, known bool) {
	for by, epoch := range said {
		if isRevoked != nil && isRevoked(by) {
			continue
		}
		if !known || epoch > highest {
			highest, known = epoch, true
		}
	}
	return highest, known
}

// Epoch is the highest epoch verified for did; known is false when none was.
func (a *AuthorityEpochs) Epoch(did string) (int64, bool, error) {
	return a.epoch(did, nil)
}

func (a *AuthorityEpochs) epoch(did string, isRevoked func(did string) bool) (int64, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	epoch, known := highestEpoch(a.highest[did], isRevoked)
	return epoch, known, nil
}

// epochsWithout is the same source without what an authority said for which
// isRevoked is true.
type epochsWithout struct {
	of        *AuthorityEpochs
	isRevoked func(did string) bool
}

func (e epochsWithout) Epoch(did string) (int64, bool, error) {
	return e.of.epoch(did, e.isRevoked)
}

func (e epochsWithout) Facts(issuer string, livePass any) (*AuthorityFacts, error) {
	return e.of.facts(issuer, livePass, e.isRevoked)
}

// Facts is the guard's authority facts for issuer: its highest epoch, the
// state the live pass records (by its authorityStateDigest), and the trusted
// authorities. It makes an AuthorityEpochs an AuthoritySource.
func (a *AuthorityEpochs) Facts(issuer string, livePass any) (*AuthorityFacts, error) {
	return a.facts(issuer, livePass, nil)
}

// WithoutRevoked is the same source without what an authority for which
// isRevoked is true said.
func (a *AuthorityEpochs) WithoutRevoked(isRevoked func(did string) bool) AuthoritySource {
	return epochsWithout{a, isRevoked}
}

func (a *AuthorityEpochs) facts(issuer string, livePass any, isRevoked func(did string) bool) (*AuthorityFacts, error) {
	out := &AuthorityFacts{TrustedAuthorities: a.trusted, AuthorityChecking: a.checking}
	if epoch, known, _ := a.epoch(issuer, isRevoked); known {
		out.LastSeenEpoch = &epoch
	}
	pass, _ := livePass.(map[string]any)
	subject, _ := pass["credentialSubject"].(map[string]any)
	if digest, ok := subject["authorityStateDigest"].(string); ok {
		a.mu.Lock()
		if state, ok := a.states[digest]; ok {
			out.State = state
		}
		a.mu.Unlock()
	}
	return out, nil
}
