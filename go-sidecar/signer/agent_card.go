// The Vouch Credential on an A2A Agent Card. The Python reference is
// vouch.guard.a2a and vouch.guard._cards.

package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// What the credential on an Agent Card must name, and the refusal details for a
// card.
const (
	AgentCardAction   = "operate"
	AgentCardResource = "a2a:agent-card"
	// AgentCardField is the member of a card that holds its credential.
	AgentCardField = "vouchCredential"

	GuardDetailCardChanged = "the card does not match its credential: it was changed after signing, or the " +
		"credential was signed for another card"
	GuardDetailCardAddress = "an address in the card is not a plain https address"
	GuardDetailCardForeign = "an address in the card does not belong to the agent that signed it"
)

// The most that a card may nest lists and objects.
const maxCardNesting = 128

// CheckAgentCard decides whether an Agent Card's credential is good for this
// card. card is the card as it was received: its JSON text ([]byte or string),
// which is the form to give when you have it, or a map.
//
// The credential must name the action "operate", the card's url as its target,
// "a2a:agent-card" as its resource and the digest of the whole card
// (intent.cardDigest). Every address where the agent is called must be a plain
// https address, and one the signer may speak for.
//
// A card is a page that many peers check, so its credential is not marked used.
// singleUse true marks it used once every check passed, and holds it to the
// lifetime cap of a call.
func (g *Guard) CheckAgentCard(card any, singleUse bool) GuardDecision {
	members, byName, problem := readAgentCard(card)
	if problem != "" {
		refused := guardDeny(GuardReasonNotReadable, problem)
		refused.Help, _ = help.For(refused.Reason, refused.Detail)
		refused.Code, _ = help.CodeFor(refused.Reason, refused.Detail)
		return refused
	}
	var credential any
	switch v := byName[AgentCardField].(type) {
	case nil:
	case string:
		credential = v
	default:
		text, err := core.Marshal(v)
		if err == nil {
			credential = text
		}
	}
	call := GuardCall{
		Action: AgentCardAction, Resource: AgentCardResource, Target: cardIdentity(byName), Transport: "a2a",
		Presentation: !singleUse, logResource: AgentCardResource,
	}
	call.then = func(allowed GuardDecision) *GuardDecision {
		return g.cardRefusal(members, byName, allowed)
	}
	return g.Check(credential, call)
}

// cardRefusal is nil when the verified credential is good for this card.
func (g *Guard) cardRefusal(card cardObject, byName map[string]any, allowed GuardDecision) *GuardDecision {
	passport := allowed.Passport
	refuse := func(reason, detail, note string) *GuardDecision {
		return &GuardDecision{Reason: reason, Detail: detail, Note: note, Issuer: allowed.Issuer, Passport: passport}
	}
	digest, err := cardDigest(byName)
	if claimed, _ := passport.Intent["cardDigest"].(string); err != nil || claimed != digest {
		return refuse(GuardReasonMismatch, GuardDetailCardChanged, "")
	}
	addresses := cardAddresses(card)
	for _, a := range addresses {
		if a.called && (a.kind != "address" || !plainAddress(a.text())) {
			return refuse(GuardReasonNotReadable, GuardDetailCardAddress, a.place)
		}
	}
	p, signer := g.policy, passport.Issuer
	if _, pinned := p.Keys[signer]; pinned || containsDID(p.Issuers, signer) || containsDID(p.Roots, signer) {
		return nil
	}
	var grants []map[string]any
	chain := passport.DelegationChain
	if p.DelegatesAccepted && len(chain) > 0 && containsDID(p.Roots, chain[0].Issuer) {
		for _, link := range chain {
			grants = append(grants, link.Intent)
		}
	}
	var foreign *cardAddress
	for i := range addresses {
		a := &addresses[i]
		if ownsURL(signer, a.text()) || (len(grants) > 0 && allCover(grants, a.value)) {
			continue
		}
		foreign = a
		break
	}
	url := cardURL(byName)
	if foreign == nil && (len(grants) > 0 || url != "") {
		return nil
	}
	detail, note := allowed.Issuer, ""
	if foreign != nil {
		note = foreign.place
		if len(grants) > 0 || ownsURL(signer, url) {
			// The signer is fine, one more address is not: it is somebody else's
			// or outside the grant. Or, with no grant, it is not https, so
			// nothing shows whose it is.
			detail = GuardDetailCardAddress
			if len(grants) > 0 || httpsAddress(foreign.text()) {
				detail = GuardDetailCardForeign
			}
		}
	}
	// The passport is left out, as for any other untrusted issuer.
	return &GuardDecision{Reason: GuardReasonUntrustedIssuer, Detail: detail, Note: note, Issuer: allowed.Issuer}
}

// AgentCardDigest is what a card's credential carries as intent.cardDigest:
// "sha256:" and the SHA-256 of the RFC 8785 JSON of the card without its
// vouchCredential.
func AgentCardDigest(card any) (string, error) {
	_, byName, problem := readAgentCard(card)
	if problem != "" {
		return "", errors.New("vouch: the agent card cannot be read: " + problem)
	}
	return cardDigest(byName)
}

// AgentCardTarget is what a card's credential names as intent.target: the
// card's url, else its name.
func AgentCardTarget(card any) (string, error) {
	_, byName, problem := readAgentCard(card)
	if problem != "" {
		return "", errors.New("vouch: the agent card cannot be read: " + problem)
	}
	return cardIdentity(byName), nil
}

func cardDigest(card map[string]any) (string, error) {
	body := make(map[string]any, len(card))
	for name, value := range card {
		if name != AgentCardField {
			body[name] = value
		}
	}
	text, err := core.Marshal(body)
	if err != nil {
		return "", err
	}
	canonical, err := CanonicalizeJSON(text)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// cardURL is the url a card speaks for: its url (A2A 0.x), else the url of the
// first entry of supportedInterfaces (A2A 1.0). "" when it names none.
func cardURL(card map[string]any) string {
	if url, _ := card["url"].(string); url != "" {
		return url
	}
	for _, field := range []string{"supportedInterfaces", "supported_interfaces"} {
		if interfaces, _ := card[field].([]any); len(interfaces) > 0 {
			first, _ := interfaces[0].(map[string]any)
			url, _ := first["url"].(string)
			return url
		}
	}
	return ""
}

func cardIdentity(card map[string]any) string {
	if url := cardURL(card); url != "" {
		return url
	}
	if name, _ := card["name"].(string); name != "" {
		return name
	}
	return "a2a:agent"
}

// -- reading a card ----------------------------------------------------------

// cardObject is a JSON object with its members in the order they are written,
// which decides which address is named first.
type cardObject []cardMember

type cardMember struct {
	name  string
	value any // cardObject, []any, string, json.Number, bool or nil
}

// readAgentCard reads a card once for every check: its members in order, and by
// name. problem is the refusal detail when it cannot be used.
func readAgentCard(card any) (cardObject, map[string]any, string) {
	var text []byte
	switch v := card.(type) {
	case []byte:
		text = v
	case string:
		text = []byte(v)
	case json.RawMessage:
		text = v
	case map[string]any:
		if v == nil {
			return nil, nil, GuardDetailNotObject
		}
		encoded, err := jsonText(v)
		if err != nil {
			return nil, nil, GuardDetailNotJSON
		}
		text = encoded
	default:
		return nil, nil, GuardDetailNotObject
	}
	if pyjson.Depth(text) > maxCardNesting {
		return nil, nil, GuardDetailTooDeep
	}
	switch pyjson.Check(text, pyjson.Options{}) {
	case pyjson.None:
	case pyjson.NotObject:
		return nil, nil, GuardDetailNotObject
	default:
		return nil, nil, GuardDetailNotJSON
	}
	decoder := json.NewDecoder(strings.NewReader(string(text)))
	decoder.UseNumber()
	value, err := readOrdered(decoder)
	if err != nil {
		return nil, nil, GuardDetailNotJSON
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, nil, GuardDetailNotJSON
	}
	members, ok := value.(cardObject)
	if !ok {
		return nil, nil, GuardDetailNotObject
	}
	return members, byName(members).(map[string]any), ""
}

func readOrdered(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := cardObject{}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			value, err := readOrdered(decoder)
			if err != nil {
				return nil, err
			}
			text, _ := name.(string)
			object = append(object, cardMember{text, value})
		}
		_, err = decoder.Token()
		return object, err
	case json.Delim('['):
		list := []any{}
		for decoder.More() {
			value, err := readOrdered(decoder)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err = decoder.Token()
		return list, err
	}
	return token, nil
}

// byName is a value read by readOrdered with its objects as maps.
func byName(value any) any {
	switch v := value.(type) {
	case cardObject:
		out := make(map[string]any, len(v))
		for _, m := range v {
			out[m.name] = byName(m.value)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = byName(item)
		}
		return out
	}
	return value
}

// -- the addresses a card gives ----------------------------------------------

type cardAddress struct {
	// place is where the card says it, such as "supportedInterfaces[0].url".
	place string
	value any
	// called: A2A has callers read it, as the card's url and its interfaces.
	called bool
	// kind is "address", "list" (a member that must list interfaces and does
	// not) or "tenant" (a tenant that is not one plain name).
	kind string
}

func (a cardAddress) text() string {
	text, _ := a.value.(string)
	return text
}

// What A2A puts in a member it defines, whose addresses are not where the agent
// is called: one text, a list of texts, anything, an object of named members
// (cardShapes) or a list of such objects (cardObjects).
type cardShape int

const (
	shapeNone cardShape = iota
	shapeText
	shapeTexts
	shapeAny
)

type cardShapes map[string]any

type cardObjects struct{ shapes cardShapes }

// spellings adds the snake_case spelling of each name.
func spellings(shapes cardShapes) cardShapes {
	out := cardShapes{}
	for name, shape := range shapes {
		out[name] = shape
		var snake strings.Builder
		for i := 0; i < len(name); i++ {
			c := name[i]
			if i > 0 && c >= 'A' && c <= 'Z' && (name[i-1] >= 'a' && name[i-1] <= 'z' || name[i-1] >= '0' && name[i-1] <= '9') {
				snake.WriteByte('_')
			}
			snake.WriteByte(c)
		}
		if other := strings.ToLower(snake.String()); shapes[other] == nil {
			out[other] = shape
		}
	}
	return out
}

var (
	skillShapes = spellings(cardShapes{
		"description": shapeText, "examples": shapeTexts, "id": shapeText, "inputModes": shapeTexts,
		"name": shapeText, "outputModes": shapeTexts, "security": shapeAny, "securityRequirements": shapeAny,
		"tags": shapeTexts,
	})
	extensionShapes = cardShapes{"description": shapeText, "params": shapeAny, "uri": shapeText}
	interfaceShapes = spellings(cardShapes{"protocolBinding": shapeText, "protocolVersion": shapeText, "transport": shapeText})
	topShapes       = spellings(cardShapes{
		"$schema": shapeText, "@context": shapeAny, "authentication": shapeAny,
		"capabilities":      cardShapes{"extensions": cardObjects{extensionShapes}},
		"defaultInputModes": shapeTexts, "defaultOutputModes": shapeTexts, "description": shapeText,
		"documentationUrl": shapeText, "iconUrl": shapeText, "name": shapeText, "preferredTransport": shapeText,
		"protocolVersion": shapeText, "provider": cardShapes{"organization": shapeText, "url": shapeText},
		"security": shapeAny, "securityRequirements": shapeAny, "securitySchemes": shapeAny, "signatures": shapeAny,
		"skills": cardObjects{skillShapes}, "version": shapeText,
		// The credential itself, under the one name the digest leaves out.
		AgentCardField: shapeAny,
	})
)

// foldedName is a member's name as the loosest reader takes it: some do not
// look at case, and A2A readers take supported_interfaces too.
func foldedName(name string) string {
	if strings.ContainsRune(name, 'İ') {
		return name // its folding is two letters, so it is none of ours
	}
	return strings.NewReplacer("_", "", "-", "", "ſ", "s", "ß", "ss").Replace(strings.ToLower(name))
}

func under(place, name string) string {
	if place == "" {
		return name
	}
	return place + "." + name
}

func cardAddresses(card cardObject) []cardAddress {
	var found []cardAddress
	for _, m := range card {
		switch foldedName(m.name) {
		case "url":
			if m.value != nil && m.value != "" {
				found = append(found, cardAddress{m.name, m.value, true, "address"})
			}
		case "supportedinterfaces", "additionalinterfaces":
			if list, ok := m.value.([]any); ok {
				for i, entry := range list {
					addInterface(&found, fmt.Sprintf("%s[%d]", m.name, i), entry)
				}
			} else if m.value != nil {
				found = append(found, cardAddress{m.name, m.value, true, "list"})
			}
		default:
			addMember(&found, "", m.name, m.value, topShapes)
		}
	}
	return found
}

func addInterface(found *[]cardAddress, place string, entry any) {
	named := false
	object, _ := entry.(cardObject)
	for _, m := range object {
		switch foldedName(m.name) {
		case "url":
			named = true
			*found = append(*found, cardAddress{under(place, m.name), m.value, true, "address"})
		case "tenant":
			// A client writes it into the path of the address it calls.
			if !plainTenant(m.value) {
				*found = append(*found, cardAddress{under(place, m.name), m.value, true, "tenant"})
			}
		default:
			addMember(found, place, m.name, m.value, interfaceShapes)
		}
	}
	if !named {
		*found = append(*found, cardAddress{under(place, "url"), nil, true, "address"})
	}
}

// addMember adds the addresses in the member name of an object A2A defines.
func addMember(found *[]cardAddress, within, name string, value any, shapes cardShapes) {
	place := under(within, name)
	switch shape := shapes[name].(type) {
	case cardShapes:
		if object, ok := value.(cardObject); ok {
			for _, m := range object {
				addMember(found, place, m.name, m.value, shape)
			}
			return
		}
	case cardObjects:
		if list, ok := value.([]any); ok {
			for i, entry := range list {
				at := fmt.Sprintf("%s[%d]", place, i)
				if object, ok := entry.(cardObject); ok {
					for _, m := range object {
						addMember(found, at, m.name, m.value, shape.shapes)
					}
				} else {
					addOthers(found, at, name, entry)
				}
			}
			return
		}
	case cardShape:
		if holds(shape, value) {
			return
		}
	}
	addOthers(found, place, name, value)
}

func holds(shape cardShape, value any) bool {
	switch shape {
	case shapeAny:
		return true
	case shapeText:
		_, ok := value.(string)
		return ok
	case shapeTexts:
		list, ok := value.([]any)
		return ok && !slices.ContainsFunc(list, func(v any) bool { _, text := v.(string); return !text })
	}
	return false
}

// addOthers adds the addresses under a member A2A does not define.
func addOthers(found *[]cardAddress, place, name string, value any) {
	switch v := value.(type) {
	case cardObject:
		for _, m := range v {
			addOthers(found, under(place, m.name), m.name, m.value)
		}
	case []any:
		for i, inner := range v {
			addOthers(found, fmt.Sprintf("%s[%d]", place, i), name, inner)
		}
	case string:
		if isAddress(name, v) {
			*found = append(*found, cardAddress{place, v, false, "address"})
		}
	}
}
