// Package transport seals envelopes and signs routes.
//
// Nothing here connects to anything. You give a TransportManager the
// transports that do, and it picks the first one that reaches the peer. Every
// function takes the request's members, with the same names in every Vouch
// Protocol SDK. "now" is the current time unless you give it.
package transport

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/rulesreq"
)

// Members is a rule's request members, or its answer.
type Members = rulesreq.Members

func run(fn string, members Members, needsNow bool, defaults Members) (Members, error) {
	return rulesreq.Run(core.TransportRules, rulesreq.Request(fn, members, needsNow, defaults))
}

var (
	// ErrTransportUnavailable: this transport cannot reach the peer, try the
	// next one.
	ErrTransportUnavailable = errors.New("transport unavailable")
	// ErrPayloadIntegrity: the envelope no longer matches its seal, stop.
	ErrPayloadIntegrity = errors.New("envelope cargo no longer matches the digest it was sealed with")
)

// BuildEnvelope seals a credential ("from", "to", "payload" as JSON text, and
// as you like "attestations" and "provenance"). The answer has the "wire" text
// to send.
func BuildEnvelope(members Members) (Members, error) {
	return run("envelopeSeal", members, true, nil)
}

// OpenEnvelope reads an envelope's wire text and checks its seal. An altered
// envelope gives an error that is ErrPayloadIntegrity.
func OpenEnvelope(wire string) (Members, error) {
	answer, err := run("envelopeOpen", Members{"wire": wire}, false, nil)
	if err != nil {
		return nil, err
	}
	if reason, refused := answer["refused"].(string); refused {
		if answer["altered"] == true {
			return nil, fmt.Errorf("%w (%s)", ErrPayloadIntegrity, reason)
		}
		return nil, errors.New(reason)
	}
	return answer, nil
}

// BuildRouteRecord signs a record of where you can be reached ("seedB64",
// "did", "endpoint").
func BuildRouteRecord(members Members) (Members, error) {
	return run("routeBuild", members, true, Members{"lastSeq": 0})
}

// FinishRouteRecord adds a signature made elsewhere to an unsigned record.
func FinishRouteRecord(members Members) (Members, error) {
	return run("routeFinish", members, true, nil)
}

// VerifyRouteRecord checks a route record's signature and end time ("record").
func VerifyRouteRecord(members Members) (Members, error) {
	return run("routeVerify", members, true, nil)
}

// AcceptRouteRecord says whether a record you were handed may be used for
// "did".
func AcceptRouteRecord(members Members) (Members, error) {
	return run("routeAccept", members, true, Members{"highestSeq": nil})
}

// AnnounceRoute says whether a lookup service may keep a record it was sent.
func AnnounceRoute(members Members) (Members, error) {
	return run("routeAnnounce", members, true, Members{"held": nil, "floor": nil})
}

// RouteFloor is the lowest record number to remember once a held record ends.
func RouteFloor(members Members) (Members, error) { return run("routeFloor", members, true, nil) }

func textOf(answer Members, err error, name string) (string, error) {
	if err != nil {
		return "", err
	}
	text, ok := answer[name].(string)
	if !ok {
		return "", fmt.Errorf("the core gave no %s", name)
	}
	return text, nil
}

// RouteFingerprint is the key a lookup service files a DID under.
func RouteFingerprint(did string) (string, error) {
	answer, err := run("fingerprint", Members{"did": did}, false, nil)
	return textOf(answer, err, "fingerprint")
}

// UdnaAddress is the udna:// address of a DID's lane. "" means the default
// lane.
func UdnaAddress(did, facet string) (string, error) {
	members := Members{"did": did}
	if facet != "" {
		members["facet"] = facet
	}
	answer, err := run("address", members, false, nil)
	return textOf(answer, err, "address")
}

// ParseUdnaAddress gives the DID and lane of a udna:// address.
func ParseUdnaAddress(address string) (Members, error) {
	return run("address", Members{"address": address}, false, nil)
}

// InboxURL gives the inbox URL of a did:web on its own domain.
func InboxURL(did string) (Members, error) {
	return run("inbox", Members{"did": did}, false, nil)
}

// Transport is one way to reach a peer. It is addressed by DID, never by
// place, and must not change the wire text it is given.
type Transport interface {
	// Name is a short lower-case name, such as "http".
	Name() string
	// CanRoute is a cheap check of whether this transport could reach did.
	CanRoute(ctx context.Context, did string) bool
	// Resolve says where to reach did. "" with no error tries the next one.
	Resolve(ctx context.Context, did string) (string, error)
	// Send sends the wire text to the place Resolve gave, and gives the reply.
	Send(ctx context.Context, wire, to string) (any, error)
}

// DeliveryResult is what a dispatch did.
type DeliveryResult struct {
	Transport  string
	Locator    string
	EnvelopeID string
	Response   any
	// Attempts lists every transport tried, in order.
	Attempts []string
}

// TransportManager sends an envelope by the first transport that reaches the
// peer.
type TransportManager struct{ transports []Transport }

// NewTransportManager takes transports in the order you prefer them. At least
// one.
func NewTransportManager(transports ...Transport) (*TransportManager, error) {
	if len(transports) == 0 {
		return nil, errors.New("TransportManager requires at least one transport")
	}
	return &TransportManager{slices.Clone(transports)}, nil
}

// Dispatch delivers the envelope wire to the peer it names. The seal is checked
// first: an altered envelope is never routed.
func (m *TransportManager) Dispatch(ctx context.Context, wire string) (*DeliveryResult, error) {
	opened, err := OpenEnvelope(wire)
	if err != nil {
		return nil, err
	}
	did, _ := opened["to"].(string)
	envelopeID, _ := opened["envelopeId"].(string)
	var attempts []string
	var last error
	for _, transport := range m.transports {
		if !transport.CanRoute(ctx, did) {
			continue
		}
		name := transport.Name()
		attempts = append(attempts, name)
		to, err := transport.Resolve(ctx, did)
		if err == nil && to == "" {
			continue
		}
		var reply any
		if err == nil {
			reply, err = transport.Send(ctx, wire, to)
		}
		switch {
		case err == nil:
			return &DeliveryResult{name, to, envelopeID, reply, attempts}, nil
		case errors.Is(err, ErrPayloadIntegrity):
			return nil, err
		default:
			last = fmt.Errorf("%s: %w", name, err)
		}
	}
	tried := "none"
	if len(attempts) > 0 {
		tried = strings.Join(attempts, ", ")
	}
	if last == nil {
		return nil, fmt.Errorf("no transport could deliver to %s (tried: %s)", did, tried)
	}
	return nil, fmt.Errorf("no transport could deliver to %s (tried: %s): %w", did, tried, last)
}
