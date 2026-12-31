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
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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
type AgentIdentity struct {
	signer *Signer
	// held is the post-quantum keys of this identity, as Save writes them. It
	// signs with these and with no other: a key that is neither saved nor
	// published is one nobody can check.
	held map[string]any
	// chain is the grant chain this identity works under (root first), when
	// it was made by Helper or IssueReplica, or was given its job card once:
	// Sign, Delegate, Helper and SignCall use it when no grant is given.
	// chainMu guards it, as one identity may sign from many goroutines.
	chainMu sync.Mutex
	chain   []map[string]any
}

// heldOwn is the chain this identity holds, or nil.
func (a *AgentIdentity) heldOwn() []map[string]any {
	a.chainMu.Lock()
	defer a.chainMu.Unlock()
	return a.chain
}

// hold sets the chain this identity works under.
func (a *AgentIdentity) hold(chain []map[string]any) {
	a.chainMu.Lock()
	defer a.chainMu.Unlock()
	a.chain = chain
}

// keep remembers a chain given once, so later calls need no ParentChain. A
// chain this identity already holds is kept.
func (a *AgentIdentity) keep(chain, given []map[string]any) {
	if given == nil {
		return
	}
	a.chainMu.Lock()
	defer a.chainMu.Unlock()
	if a.chain == nil {
		a.chain = chain
	}
}

// NewAgentIdentity makes a new identity, with its Ed25519 key and its ML-DSA-44
// post-quantum key: it signs both proofs by default. For an ML-DSA-65 key,
// make one with GenerateMLDSAKey(AlgorithmMLDSA65) and pass it to
// LoadAgentIdentity as Config.MLDSAPrivateKey. With a domain it is
// did:web:<domain>; with "" it is a did:key, which anyone can check with
// nothing to look up.
//
// It is held in memory only, and is gone when the program ends. To keep it,
// call Save, and open it with LoadAgentIdentity(Config{UseSaved: true}).
func NewAgentIdentity(domain string) (*AgentIdentity, error) {
	made, err := GenerateIdentity(domain)
	if err != nil {
		return nil, err
	}
	cfg := Config{DID: made.DID, Ed25519Seed: made.Seed}
	if pqdefault.On() {
		// The identity holds its post-quantum key (ML-DSA-44) from the
		// start, so it signs both proofs and Save keeps the key.
		_, postQuantum, err := GenerateMLDSAKey(AlgorithmMLDSA44)
		if err != nil {
			return nil, fmt.Errorf("vouch: ML-DSA-44 keygen failed: %w", err)
		}
		cfg.MLDSAPrivateKey = postQuantum
	}
	return LoadAgentIdentity(cfg)
}

// LoadAgentIdentity opens an identity from the DID and the 32 byte seed you
// kept. DefaultExpirySeconds and the post-quantum keys in the Config are
// optional.
//
// A did:key must be the one this key makes. The key of a did:web is in its DID
// document, which verifiers check when they look it up.
//
// With UseSaved (and no Ed25519Seed) it opens the identity this computer
// saved, the one "vouch init" made, as AgentIdentity.load() does in Python. A
// Config with neither is refused, so a lost seed never opens the saved
// identity by mistake. It takes the key VOUCH_KEY
// names, else the identity cfg.DID (or VOUCH_DID) names in the keystore, else
// the only one saved there. A locked identity opens with VOUCH_KEY_PASSPHRASE,
// and its saved post-quantum keys come with it. Several saved and none chosen is
// an error.
func LoadAgentIdentity(cfg Config) (*AgentIdentity, error) {
	switch {
	case cfg.UseSaved && cfg.Ed25519Seed != nil:
		return nil, errors.New("vouch: give LoadAgentIdentity either Ed25519Seed or UseSaved, not both")
	case cfg.UseSaved:
		if err := openSaved(&cfg); err != nil {
			return nil, err
		}
		cfg.UseSaved = false
	case cfg.Ed25519Seed == nil:
		return nil, errors.New("vouch: LoadAgentIdentity needs the identity's Ed25519Seed. " +
			"To open the identity vouch init saved, pass Config{UseSaved: true}")
	}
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
	// New makes keys of its own for the ones it is not given. An identity signs
	// with its own keys only, so those are dropped.
	if cfg.TokenMLDSA65PrivateKey == nil {
		s.tokenPrivate, s.tokenPublic = nil, nil
	}
	held := map[string]any{}
	if !isNilValue(cfg.MLDSAPrivateKey) {
		secret, err := cfg.MLDSAPrivateKey.MarshalBinary()
		if err != nil {
			return nil, err
		}
		public := mldsaPublicBytes(s.mldsaPublic)
		held["mldsaSecretKey"], held["mldsaPublicKey"] = secret, public
	}
	if cfg.SLHDSA128SecretKey != nil {
		held["slhdsa128SecretKey"], held["slhdsa128PublicKey"] = bytes.Clone(cfg.SLHDSA128SecretKey), s.slhdsa128Public
	}
	return &AgentIdentity{signer: s, held: held}, nil
}

// identityStore runs one rule of the keystore. A refusal is the error.
func identityStore(request map[string]any, into any) error {
	answer, err := core.IdentityStore(request)
	if err != nil {
		return coreError(err)
	}
	defer clear(answer)
	var refused struct {
		Refusal *string `json:"refusal"`
	}
	if err := json.Unmarshal(answer, &refused); err != nil {
		return err
	}
	if refused.Refusal != nil {
		return errors.New(*refused.Refusal)
	}
	return json.Unmarshal(answer, into)
}

// openSaved fills cfg from the identity this computer saved.
func openSaved(cfg *Config) error {
	request := map[string]any{"fn": "load"}
	if cfg.DID != "" {
		request["did"] = cfg.DID
	}
	var found struct {
		Keys struct {
			DID             string `json:"did"`
			Ed25519Seed     []byte `json:"ed25519Seed"`
			MLDSASecret     []byte `json:"mldsaSecretKey"`
			MLDSAPublic     []byte `json:"mldsaPublicKey"`
			SLHDSA128Secret []byte `json:"slhdsa128SecretKey"`
		} `json:"keys"`
	}
	if err := identityStore(request, &found); err != nil {
		return err
	}
	cfg.DID, cfg.Ed25519Seed = found.Keys.DID, found.Keys.Ed25519Seed
	if found.Keys.MLDSASecret != nil && cfg.MLDSAPrivateKey == nil {
		key, err := ParseMLDSAPrivateKey(found.Keys.MLDSASecret)
		if err != nil {
			return errors.New("vouch: the saved post-quantum key cannot be read")
		}
		public := mldsaPublicBytes(mldsaPublicOf(key))
		if public == nil || !bytes.Equal(public, found.Keys.MLDSAPublic) {
			return errors.New("vouch: the saved post-quantum keys do not belong together")
		}
		cfg.MLDSAPrivateKey = key
	}
	if found.Keys.SLHDSA128Secret != nil && cfg.SLHDSA128SecretKey == nil {
		cfg.SLHDSA128SecretKey = found.Keys.SLHDSA128Secret
	}
	return nil
}

// AgentIdentityFromBackend is an identity whose Ed25519 key is held elsewhere (a
// cloud key service, a hardware key) and never comes here. sign gets the 64
// bytes to sign and returns the 64 byte signature, or nil when it cannot. The
// signature is checked under publicKey before a credential is handed out. It
// signs, delegates and verifies; it cannot sign post-quantum or be saved.
func AgentIdentityFromBackend(did string, publicKey ed25519.PublicKey, sign func(input []byte) []byte) (*AgentIdentity, error) {
	if !strings.HasPrefix(did, "did:") {
		return nil, errors.New("vouch: AgentIdentityFromBackend needs the identity's DID")
	}
	if sign == nil {
		return nil, errors.New("vouch: sign callback is required")
	}
	public := bytes.Clone(publicKey)
	checked := func(input []byte) []byte {
		signature := sign(input)
		if len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, input, signature) {
			return nil
		}
		return signature
	}
	s, err := NewBackend(did, public, checked, 0)
	if err != nil {
		return nil, err
	}
	if IsDIDKey(did) {
		named, err := Ed25519FromDIDKey(did)
		if err != nil || !bytes.Equal(named, public) {
			return nil, errors.New("vouch: the did:key does not belong to this public key")
		}
	}
	return &AgentIdentity{signer: s}, nil
}

// Save saves this identity in the keystore (~/.vouch/keys), or in keyDir when it
// is not "", locked with passphrase. With "" a random lock is made and kept in
// the OS vault (the macOS Keychain, Windows DPAPI, systemd-creds or the Secret
// Service on Linux; VOUCH_VAULT chooses), else VOUCH_KEY_PASSPHRASE locks it;
// with neither, nothing is saved and the error says what to do. It returns
// where, and how it is locked.
func (a *AgentIdentity) Save(passphrase, keyDir string) (string, error) {
	if a.signer.signFunc != nil {
		return "", fmt.Errorf("vouch: the key of %s is held elsewhere, so there is nothing here to save", shown.DID(a.DID()))
	}
	keys := map[string]any{
		"did":              a.DID(),
		"ed25519Seed":      []byte(a.signer.ed25519Private.Seed()),
		"ed25519PublicKey": []byte(a.signer.ed25519Public),
	}
	for name, value := range a.held {
		keys[name] = value
	}
	request := map[string]any{"fn": "save", "keys": keys}
	if passphrase != "" {
		request["passphrase"] = passphrase
	}
	if keyDir != "" {
		request["keyDir"] = keyDir
	}
	var saved struct {
		Location string `json:"location"`
	}
	if err := identityStore(request, &saved); err != nil {
		return "", err
	}
	return saved.Location, nil
}

// CheckStructureOnly checks a credential's shape and dates WITHOUT checking any
// signature. It never says who made the credential: anyone can write one that
// passes. Use it to reject junk early or to show a credential, never to trust
// one. It returns no passport. With expectedResource "" the resource is not
// compared.
func CheckStructureOnly(credential any, expectedResource string) (VerifyOutcome, error) {
	text, err := jsonText(credential)
	if err != nil {
		return VerifyOutcome{Reason: "the credential is not a JSON object"}, nil
	}
	if found := pyjson.Check(text, pyjson.Options{}); found != pyjson.None {
		return VerifyOutcome{Reason: "the credential is not a JSON object"}, nil
	}
	request := map[string]any{
		"credential":       json.RawMessage(text),
		"now":              time.Now().UTC().Format("2006-01-02T15:04:05.000000Z07:00"),
		"clockSkewSeconds": 30,
	}
	if expectedResource != "" {
		request["expectedResource"] = expectedResource
	}
	answer, err := core.CheckStructureOnly(request)
	if err != nil {
		return VerifyOutcome{Reason: "the credential is malformed"}, nil
	}
	var said struct {
		Problem *string `json:"problem"`
	}
	if err := json.Unmarshal(answer, &said); err != nil {
		return VerifyOutcome{}, err
	}
	if said.Problem != nil {
		return VerifyOutcome{Reason: *said.Problem}, nil
	}
	return VerifyOutcome{Valid: true}, nil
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
// grant (ParentCredential, ParentChain, the chain this identity was made with,
// or the one VOUCH_GRANT names) an action outside the grant is refused. Say
// what the action spends with Intent: map[string]any{"amount": 50}.
func (a *AgentIdentity) Sign(opts SignOptions) (map[string]any, error) {
	if len(opts.DelegationChain) > 0 {
		return a.signer.Sign(opts)
	}
	if opts.ParentCredential == nil && opts.ParentChain == nil {
		opts.ParentChain = a.heldOwn()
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
	// To is the agent the grant is for: its line (AgentIdentity.AgentLine,
	// what `vouch whoami --keys` prints there). The grant then names its
	// post-quantum key, and a server that trusts this owner takes the agent's
	// calls with nothing more to set up. A DID alone works too: a server must
	// then have the agent's ML-DSA key in its policy.
	To string
	// MaxSpend caps what each action under the grant may spend. The other
	// agent then states what each action spends.
	MaxSpend *float64
	// ValidSeconds is how long the grant lasts.
	ValidSeconds int
	// ReputationScore is this agent's own, from 0 to 100.
	ReputationScore *int
	// ParentChain is the grant chain this agent holds, to pass on part of it.
	// Left out, it is the chain this identity was made with (Helper,
	// IssueReplica), else the grant VOUCH_GRANT names, when there is one.
	ParentChain []map[string]any
	// PostQuantum says whether the grant carries the post-quantum proofs
	// too. nil, the default, means yes; Bool(false) signs it with the
	// Ed25519 key alone (as SignOptions.PostQuantum).
	PostQuantum *bool
}

// Delegate gives another agent a permission, or part of the one this agent
// holds. What comes back is the whole grant chain, root first: hand it to the
// other agent, which signs with it as SignOptions.ParentChain. Give the other
// agent's line as To, and the grant names its post-quantum key: a company pins
// its own keys at a server, and no agent's.
func (a *AgentIdentity) Delegate(opts DelegateOptions) ([]map[string]any, error) {
	if opts.To == "" {
		return nil, errors.New("a grant needs To, the line or the DID of the agent it is for")
	}
	if problem, err := grantResourceProblem(opts.Resource); err != nil {
		return nil, err
	} else if problem != "" {
		return nil, errors.New(problem)
	}
	if opts.ParentChain == nil {
		opts.ParentChain = a.heldOwn()
	}
	intent := map[string]any{"action": opts.Action, "target": opts.Target, "resource": opts.Resource}
	if err := NameDelegatee(intent, opts.To); err != nil {
		return nil, err
	}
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
		PostQuantum: opts.PostQuantum,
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
// agent signed is checked with its own keys (Ed25519, and ML-DSA when it holds
// one, whose proof is then required), and any other as VerifyWith checks it:
// the options say whose key to use and who may start a chain of grants. As
// every verifier, it refuses a credential with no post-quantum proof unless
// WithRequirePostQuantum(false) is given.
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
		own := []VerifyOption{WithPublicKey(a.signer.PublicKeyEd25519())}
		if mldsa := a.signer.PublicKeyMLDSA(); mldsa != nil {
			own = append(own, WithMLDSAPublicKey(mldsa))
		}
		opts = append(own, opts...)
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
