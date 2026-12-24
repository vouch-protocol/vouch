package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/readfile"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// AgentIdentity is one object that holds an agent's identity, and signs,
// grants and verifies with it:
//
//	agent, err := signer.NewAgentIdentity("")
//	credential, err := agent.Sign(signer.SignOptions{
//		Action: "read", Target: "reports-api", Resource: "reports/q3"})
//	outcome, err := agent.Verify(credential)
//
// When the environment variable VOUCH_GRANT names the file of a grant, the
// agent signs under that grant, unless the code gives another.
type AgentIdentity struct{ signer *Signer }

// NewAgentIdentity makes a new identity. With a domain it is
// did:web:<domain>; with "" it is a did:key, which anyone can check with
// nothing to look up.
//
// It is held in memory only, and is gone when the program ends. To keep one,
// make it with GenerateIdentity, store its DID and Seed where your secrets are,
// and open it with LoadAgentIdentity.
func NewAgentIdentity(domain string) (*AgentIdentity, error) {
	made, err := GenerateIdentity(domain)
	if err != nil {
		return nil, err
	}
	return LoadAgentIdentity(Config{DID: made.DID, Ed25519Seed: made.Seed})
}

// LoadAgentIdentity opens an identity from the DID and the 32 byte seed you
// kept. DefaultExpirySeconds and the post-quantum keys in the Config are
// optional.
//
// A did:key must be the one this key makes. The key of a did:web is in its DID
// document, which verifiers check when they look it up.
func LoadAgentIdentity(cfg Config) (*AgentIdentity, error) {
	if !strings.HasPrefix(cfg.DID, "did:") {
		return nil, errors.New("vouch: LoadAgentIdentity needs the identity's DID")
	}
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if IsDIDKey(cfg.DID) {
		named, err := Ed25519FromDIDKey(cfg.DID)
		if err != nil || !bytes.Equal(named, s.PublicKeyEd25519()) {
			return nil, errors.New("vouch: the did:key does not belong to this private key")
		}
	}
	return &AgentIdentity{signer: s}, nil
}

// DID is this agent's DID.
func (a *AgentIdentity) DID() string { return a.signer.DID() }

// PublicKey is this agent's Ed25519 public key.
func (a *AgentIdentity) PublicKey() ed25519.PublicKey {
	return bytes.Clone(a.signer.PublicKeyEd25519())
}

// Signer is the Signer behind this agent, for the functions that take one.
// What it signs is not held to VOUCH_GRANT.
func (a *AgentIdentity) Signer() *Signer { return a.signer }

// Sign signs one action as a Vouch Credential, as Signer.Sign does. Under a
// grant (ParentCredential, ParentChain, or the one VOUCH_GRANT names) an
// action outside the grant is refused. Say what the action spends with
// Intent: map[string]any{"amount": 50}.
func (a *AgentIdentity) Sign(opts SignOptions) (map[string]any, error) {
	if len(opts.DelegationChain) > 0 {
		return a.signer.Sign(opts)
	}
	chain, err := a.grantFor(opts.ParentCredential, opts.ParentChain)
	if err != nil {
		return nil, err
	}
	if chain != nil {
		if to, _ := opts.Intent["delegatee"].(string); to != "" {
			return nil, fmt.Errorf("this names a delegatee, so it is a grant. Use Delegate, which gives back the whole "+
				"chain to hand on, with the grant %s names in it", grantEnv)
		}
		opts.ParentChain = chain
	}
	made, err := a.signer.Sign(opts)
	return made, underOperatorGrant(chain, err)
}

// DelegateOptions says what a grant allows, and whom.
type DelegateOptions struct {
	// Action, Target and Resource are what the other agent may do.
	Action, Target, Resource string
	// To is the DID of the agent the grant is for.
	To string
	// MaxSpend caps what each action under the grant may spend. The other
	// agent then states what each action spends.
	MaxSpend *float64
	// ValidSeconds is how long the grant lasts.
	ValidSeconds int
	// ReputationScore is this agent's own, from 0 to 100.
	ReputationScore *int
	// ParentChain is the grant chain this agent holds, to pass on part of it.
	// Left out, it is the grant VOUCH_GRANT names, when there is one.
	ParentChain []map[string]any
}

// Delegate gives another agent a permission, or part of the one this agent
// holds. What comes back is the whole grant chain, root first: hand it to the
// other agent, which signs with it as SignOptions.ParentChain.
func (a *AgentIdentity) Delegate(opts DelegateOptions) ([]map[string]any, error) {
	if opts.To == "" {
		return nil, errors.New("a grant needs To, the DID of the agent it is for")
	}
	intent := map[string]any{"action": opts.Action, "target": opts.Target, "resource": opts.Resource, "delegatee": opts.To}
	if opts.MaxSpend != nil {
		if most := *opts.MaxSpend; math.IsNaN(most) || most < 0 || most > guardMaxSafeAmount {
			return nil, fmt.Errorf("MaxSpend must be a number from 0 to %d", int64(guardMaxSafeAmount))
		}
		intent["policy"] = map[string]any{"maxSpend": *opts.MaxSpend}
	}
	operator, err := a.grantFor(nil, opts.ParentChain)
	if err != nil {
		return nil, err
	}
	chain := opts.ParentChain
	if operator != nil {
		chain = operator
	}
	grant, err := a.signer.Sign(SignOptions{
		Intent: intent, ValidSeconds: opts.ValidSeconds, ReputationScore: opts.ReputationScore, ParentChain: chain,
	})
	if err != nil {
		return nil, underOperatorGrant(operator, err)
	}
	if chain == nil {
		return []map[string]any{grant}, nil
	}
	return GrantChain(chain, grant)
}

// Verify checks a credential, given as a JSON object or as its text. One this
// agent signed is checked with its own key, and any other as VerifyWith checks
// it: the options say whose key to use and who may start a chain of grants.
// Outcome.Valid is the answer, and Outcome.Reason says why not.
//
// A credential is accepted once. A second time it is refused, unless an option
// says otherwise.
func (a *AgentIdentity) Verify(credential any, opts ...VerifyOption) (VerifyOutcome, error) {
	read, isObject := credential.(map[string]any)
	if !isObject {
		text, err := jsonText(credential)
		if err != nil || json.Unmarshal(text, &read) != nil {
			return VerifyOutcome{Reason: "the credential is malformed (Error)"}, nil
		}
		opts = append([]VerifyOption{WithCredentialText(text)}, opts...)
	}
	if credentialIssuerDID(read) == a.DID() {
		opts = append([]VerifyOption{WithPublicKey(a.signer.PublicKeyEd25519())}, opts...)
	}
	return VerifyWithOutcome(read, opts...)
}

// -- the grant VOUCH_GRANT names ----------------------------------------------------

const (
	// grantEnv names the file of the grant an operator gave this program.
	grantEnv = "VOUCH_GRANT"
	// maxGrantFile is far more than a grant or a grant chain takes.
	maxGrantFile = 1024*1024 + 64*1024
)

// grantFor is the grant chain VOUCH_GRANT names, or nil when it names none or
// the code gives a grant itself. While the variable is set, a file that cannot
// be used refuses, and so does a grant for another agent. No error names the
// file, because a model may read it; the log does.
func (a *AgentIdentity) grantFor(parent map[string]any, chain []map[string]any) ([]map[string]any, error) {
	source, set := os.LookupEnv(grantEnv)
	if !set || parent != nil || chain != nil {
		return nil, nil
	}
	if strings.TrimSpace(source) == "" {
		return nil, fmt.Errorf("%s is set but empty: give it the path of the grant", grantEnv)
	}
	if strings.HasPrefix(strings.TrimSpace(source), "{") || strings.HasPrefix(strings.TrimSpace(source), "[") {
		return nil, fmt.Errorf("%s takes the path of the grant file, not the grant", grantEnv)
	}
	grants, why := readGrant(source)
	if why != "" {
		logGrantFile(source)
		return nil, fmt.Errorf("the grant %s names cannot be used: %s", grantEnv, why)
	}
	subject, _ := grants[len(grants)-1]["credentialSubject"].(map[string]any)
	intent, _ := subject["intent"].(map[string]any)
	if to, _ := intent["delegatee"].(string); !strings.EqualFold(to, a.DID()) {
		logGrantFile(source)
		return nil, fmt.Errorf("the grant %s names is for %s, and this signs as %s", grantEnv, shown.DID(to), shown.DID(a.DID()))
	}
	return grants, nil
}

// readGrant reads a grant, or a chain of them, or says why it cannot.
func readGrant(source string) ([]map[string]any, string) {
	file := source
	if file == "~" || strings.HasPrefix(file, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "there is no home folder to find it in"
		}
		file = filepath.Join(home, file[1:])
	}
	raw, err := readfile.Regular(file, maxGrantFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, "no such file or directory"
	case errors.Is(err, os.ErrPermission):
		return nil, "permission denied"
	case err != nil:
		return nil, "it is not a file that can be read"
	case len(raw) > maxGrantFile:
		return nil, "the file is too large to be a grant or a grant chain"
	}
	if found := pyjson.Check(raw, pyjson.Options{}); found != pyjson.None && found != pyjson.NotObject {
		return nil, "it is not JSON"
	}
	var one map[string]any
	if decodeNumbers(raw, &one) == nil && len(one) > 0 {
		return []map[string]any{one}, ""
	}
	var grants []map[string]any
	if decodeNumbers(raw, &grants) == nil && len(grants) > 0 && grants[len(grants)-1] != nil {
		return grants, ""
	}
	return nil, "it is not a grant (a JSON object) or a grant chain (a JSON list)"
}

// decodeNumbers reads JSON with each number as it was written, so that a grant
// keeps the digest it was given.
func decodeNumbers(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder.Decode(into)
}

// underOperatorGrant is err, saying which grant it is about when the code did
// not name one.
func underOperatorGrant(chain []map[string]any, err error) error {
	if err == nil || chain == nil {
		return err
	}
	return fmt.Errorf("%w. The grant is the one %s names", err, grantEnv)
}

var grantFilesLogged sync.Map

// logGrantFile names the file once, for the operator.
func logGrantFile(source string) {
	if _, said := grantFilesLogged.LoadOrStore(source, true); !said {
		log.Printf("vouch: the grant %s names is %s", grantEnv, loggable(source))
	}
}
