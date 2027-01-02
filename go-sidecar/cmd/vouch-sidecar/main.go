// Command vouch-sidecar runs the Vouch Protocol signing sidecar as an HTTP
// server. It holds the agent's signing key in its own process, so the model
// that asks for signatures never has the key. It is the one sidecar: the
// Python `vouch sidecar` and the TypeScript `vouch-sidecar-ts` commands start
// this binary.
//
// Endpoints:
//
//	POST /sign          sign an intent and return a Verifiable Credential with
//	                    the post-quantum proof set (an eddsa-jcs-2022 proof
//	                    and the ML-DSA proof), or with the eddsa-jcs-2022
//	                    proof alone when signing.hybrid is false. To sign
//	                    under a grant, send it (or the grant chain, root
//	                    first) as parentCredential: the sidecar checks the
//	                    intent against it and builds the delegation links
//	                    itself.
//	POST /sign/hybrid   sign an intent with the post-quantum proof set: an
//	                    eddsa-jcs-2022 proof and the ML-DSA proof.
//	POST /sign/content  sign a piece of text for the browser extension (only
//	                    when the policy's signing.consent is on)
//	GET  /health        readiness, the agent DID, and the last signature time
//	GET  /did           the agent DID and its verification method
//	GET  /pubkey        the public keys in Multikey form
//	GET  /.well-known/did.json  the DID document for the signing key
//
// Usage:
//
//	vouch-sidecar --policy vouch-policy.json
//	VOUCH_POLICY=vouch-policy.json vouch-sidecar --did did:web:agent.example.com
//	VOUCH_KEY=ephemeral vouch-sidecar --policy vouch-policy.json
//	VOUCH_KEY=kms:aws:alias/vouch-agent vouch-sidecar --did did:web:agent.example.com
//
// The policy file is required: --policy, else VOUCH_POLICY, else
// ./vouch-policy.json (`vouch policy init --signer --action ACTION` writes
// one). Its rules say what
// this sidecar signs; it refuses to start without rules for its own DID,
// unless signing.allowAnyAction is set. Its signing section sets the validity
// window (defaultValidity, maxValidity), the post-quantum proof set (hybrid,
// on unless set to false; -hybrid=false turns it off for one run) and
// consent; its network section sets the browser origins
// (allowedOrigins) and the Host names it answers to (allowedHosts).
//
// The sidecar signs as the identity `vouch init` saved in the keystore
// (~/.vouch/keys, or keys in $VOUCH_DIR): the one for --did (or VOUCH_DID), or the only one there.
// VOUCH_KEY (or --key, which wins) names another key: a Multikey key file,
// kms:aws:<key>
// or kms:gcp:<key version> for an Ed25519 key held by AWS KMS or Google Cloud
// KMS, the private key itself (a Multikey or a key file's text), or
// ephemeral / ephemeral:<domain> for a random key that lasts for this run
// only. With no key the sidecar does not
// start. It signs both proofs by default, so the identity needs its saved
// ML-DSA key: without one the sidecar does not start and says to run
// `vouch init --add-post-quantum-key` (or to set signing.hybrid to false).
// An ephemeral identity gets a throwaway key of each kind. A passphrase-locked identity opens from the keystore with
// VOUCH_KEY_PASSPHRASE, or with a prompt on the terminal.
//
// The caller chooses how long each credential lasts with "validSeconds", up
// to signing.maxValidity; signing.defaultValidity is what it gets when it
// names none.
//
// The server listens on 127.0.0.1:8877 by default (--host or
// VOUCH_SIDECAR_HOST, --port or VOUCH_SIDECAR_PORT). To listen on another
// address set VOUCH_SIDECAR_TOKEN; the signing endpoints then require the
// header "Authorization: Bearer <token>". On a desktop, the policy's
// network.allowedOrigins and signing.consent let the browser extension use the
// sidecar (see desktop.go).
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Version of the Vouch Sidecar binary. Credentials are W3C Verifiable
// Credentials with Data Integrity proofs: by default a post-quantum proof set
// (eddsa-jcs-2022 with the ML-DSA proof of the identity's level and, when the
// identity holds that key, slhdsa128-jcs-2024), or one eddsa-jcs-2022 proof
// when signing.hybrid is false.
const Version = "1.1.0"

const (
	didEnv          = "VOUCH_DID"
	tokenEnv        = "VOUCH_SIDECAR_TOKEN"
	hostEnv         = "VOUCH_SIDECAR_HOST"
	portEnv         = "VOUCH_SIDECAR_PORT"
	otelEndpointEnv = "OTEL_EXPORTER_OTLP_ENDPOINT"

	defaultHost = "127.0.0.1"
	defaultPort = 8877
)

func main() {
	vaultMain(os.Args[1:])
	did := flag.String("did", "", "Agent DID (default "+didEnv+"). Optional when the keystore holds exactly one identity")
	host := flag.String("host", envOr(hostEnv, defaultHost), "Address to listen on (or "+hostEnv+")")
	port := flag.Int("port", envPort(portEnv, defaultPort), "HTTP listen port (or "+portEnv+")")
	keyFlag := flag.String("key", "", "Where the signing key is, in place of the keystore (or "+keyEnv+"): a key `file`, "+
		"kms:aws:<key>, kms:gcp:<key version>, or ephemeral[:<domain>]")
	otelEndpoint := flag.String("otel-endpoint", os.Getenv(otelEndpointEnv),
		"OpenTelemetry collector address for traces, for example http://localhost:4318")
	verbose := flag.Bool("verbose", false, "Log every request and the startup details")
	sensitive := flag.Bool("s", false, "Sensitive mode. Not available in this release: the sidecar does not start with it")
	flag.BoolVar(sensitive, "sensitive", false, "Sensitive mode. Not available in this release: the sidecar does not start with it")
	hybrid := flag.Bool("hybrid", true, "Sign with both proofs, Ed25519 and ML-DSA (the default). "+
		"-hybrid=false signs Ed25519 only, whatever the policy's signing.hybrid says")
	policyPath := flag.String("policy", "", "The policy `file` (or VOUCH_POLICY, else ./vouch-policy.json; "+
		"'vouch policy init --signer --action ACTION' writes one). Required. Its rules say what this sidecar signs; its signing section sets "+
		"the validity window, the post-quantum proof and consent; its network section the browser origins and host names")
	flag.Parse()

	// Sensitive mode is not offered in this release. Asking for it stops the
	// start, so a caller never believes it is on when it is not.
	if *sensitive {
		fatal(errSensitiveUnavailable)
	}

	// A setting release 4.0 removed is refused by name, never ignored. They
	// are all dropped from the environment first, since some hold secrets.
	if err := checkRemovedEnv(); err != nil {
		fatal(err)
	}

	// The policy file decides what is signed and for how long
	// (the policy package). No file, or one that does not load, stops the
	// sidecar.
	settings, err := loadSidecarPolicy(*policyPath)
	if err != nil {
		fatal(err)
	}
	// -hybrid, when given, wins over signing.hybrid.
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "hybrid" {
			settings.hybrid = *hybrid
		}
	})

	// Read the secrets once, then drop them from the environment so nothing
	// started later by this process inherits them. VOUCH_DID names the saved
	// identity when --did does not.
	envDID := os.Getenv(didEnv)
	envKey := os.Getenv(keyEnv)
	token := os.Getenv(tokenEnv)
	passphrase := passphraseFromEnv()
	os.Unsetenv(keyEnv)
	os.Unsetenv(tokenEnv)

	keys, err := keySettings(*keyFlag, envKey)
	if err != nil {
		fatal(err)
	}

	if err := checkConsentMode(settings.consent); err != nil {
		fatal(err)
	}
	tokenFile := ""
	if len(settings.origins) > 0 && token == "" {
		// Browser callers always present a token; make one once and keep it
		// where the person can paste it into the extension.
		home, err := os.UserHomeDir()
		if err != nil {
			fatal(fmt.Errorf("network.allowedOrigins needs %s or a home folder for the token file", tokenEnv))
		}
		if token, tokenFile, err = tokenFromFile(paths.Join(home, ".vouch")); err != nil {
			fatal(err)
		}
	}
	if err := checkExposure(*host, token); err != nil {
		fatal(err)
	}
	grant, grantSet := os.LookupEnv(grantEnv)
	defaultSeconds, maxSeconds := settings.defaultSeconds, settings.maxSeconds

	var id identity
	var s *signer.Signer
	var postQuantum string
	if keys.kms != "" {
		if err := cloudKeyConflicts(settings.hybrid, *sensitive); err != nil {
			fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), cloudTimeout)
		key, err := cloudKeyFor(ctx, keys.kms)
		cancel()
		if err != nil {
			fatal(err)
		}
		var cloudDID string
		cloudWant := *did
		if cloudWant == "" {
			cloudWant = envDID
		}
		s, cloudDID, err = cloudSigner(key, cloudWant, defaultSeconds)
		if err != nil {
			fatal(err)
		}
		id = identity{did: cloudDID, source: keyFromCloud}
		postQuantum = pqNone
	} else {
		id, err = resolveIdentity(keyOptions{
			did:             *did,
			envDID:          envDID,
			keyPath:         keys.path,
			inlineKey:       keys.inline,
			ephemeral:       keys.ephemeral,
			ephemeralDomain: keys.ephemeralDomain,
			keystoreDir:     defaultKeystoreDir(),
			random:          rand.Reader,
			passphrase:      passphrase,
			askPassphrase:   terminalPassphrase(),
		})
		if err != nil {
			fatal(err)
		}
		s, postQuantum, err = newSigner(id, defaultSeconds, settings.hybrid)
		if err != nil {
			fatal(err)
		}
	}

	if err := settings.policy.CheckSigner(id.did); err != nil {
		fatal(err)
	}
	if err := settings.policy.RevokedList().Check(); err != nil {
		fatal(err)
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	var tracer *traceExporter
	if *otelEndpoint != "" {
		tracer, err = newTraceExporter(*otelEndpoint, logger)
		if err != nil {
			fatal(err)
		}
	}

	var beats *sidecarBeats
	if address := settings.policy.ClientVitals; address != "" {
		target, err := newHTTPVitals(address, settings.policy.TrustedVitals, settings.policy.PinnedKeys())
		if err != nil {
			fatal(err)
		}
		// A key that lives only as long as the process has no history to
		// keep. Any other keeps its lineage, under a lock, next to the keys.
		var store *beatStore
		if !keys.ephemeral {
			keystore := defaultKeystoreDir()
			if keystore == "" {
				fatal(errors.New("heartbeat.client needs a home folder for the heartbeat lineage (~/.vouch/keys/lineage), or VOUCH_DIR"))
			}
			if store, err = openBeatStore(paths.Join(keystore, "lineage"), id.did); err != nil {
				fatal(err)
			}
		}
		target.requirePostQuantum = settings.policy.RequirePostQuantum
		beats = newSidecarBeats(s, target, store, time.Duration(settings.policy.ClientInterval)*time.Second, logger)
		beats.postQuantum = settings.hybrid
		if err := beats.check(); err != nil {
			fatal(err)
		}
	}

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	handler := newHandler(s, serverConfig{
		listen:              addr,
		did:                 id.did,
		sensitive:           *sensitive,
		hybrid:              settings.hybrid,
		postQuantum:         postQuantum,
		token:               token,
		keySource:           id.source,
		defaultValidSeconds: defaultSeconds,
		maxValidSeconds:     maxSeconds,
		loopbackOnly:        isLoopbackHost(*host),
		allowedHosts:        settings.hosts,
		logger:              logger,
		tracer:              tracer,
		allowedOrigins:      settings.origins.set(),
		consent:             &consentPolicy{mode: settings.consent, ask: osAsker{}},
		policy:              settings.policy,
		grant:               grant,
		grantSet:            grantSet,
		heartbeats:          beats,
	})

	srv := newHTTPServer(addr, handler)

	publicKey, _ := s.PublicKeyMultikey()
	logger.Info("vouch-sidecar listening",
		"address", addr, "did", id.did, "key", id.source, "public_key", publicKey,
		"mode", modeLabel(*sensitive), "hybrid", settings.hybrid, "post_quantum_key", postQuantum,
		"policy", settings.policy.Source,
		"default_validity", policy.HumanDuration(int64(defaultSeconds)),
		"max_validity", policy.HumanDuration(int64(maxSeconds)),
	)
	logger.Info("reading the policy " + settings.policy.Source + " (" + policyFoundBy(*policyPath, os.Getenv) + ")")
	if tokenFile != "" {
		logger.Info("browser callers use the token saved in " + tokenFile)
	}
	if grantSet {
		// It is read again for each request; this tells the operator now what
		// every request would be told.
		if err := grantAtStart(grant, id.did, time.Now()); err != nil {
			logger.Warn("every request is refused until this is fixed: "+err.Error(), "grant", shownSetting(grant))
		} else {
			logger.Info("signing under the grant "+grantEnv+" names", "grant", shownSetting(grant))
		}
	}
	if id.source == keyEphemeral {
		logger.Warn("dev mode: using a random key for this run only")
	}
	logger.Debug("startup details",
		"version", Version, "token_required", token != "",
		"tracing", tracer != nil, "local_only", isLoopbackHost(*host),
	)

	// Stop cleanly on Ctrl-C or a container stop: finish requests in flight
	// and send any spans still queued.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	beats.start()
	defer beats.close()

	select {
	case err := <-failed:
		if !errors.Is(err, http.ErrServerClosed) {
			fatal(err)
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}
	tracer.close()
}

// newHTTPServer is the server the sidecar listens with. "OPTIONS *" reaches
// the handler too (which refuses a target that is not a path, as the Python
// and TypeScript sidecars do) instead of Go's built-in answer.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: timeouts.readHeader,
		ReadTimeout:       timeouts.read,
		// Longer than ReadTimeout, so a client that stops sending its body
		// still gets its answer (each refusal also sets a fresh deadline).
		WriteTimeout:                 timeouts.write,
		IdleTimeout:                  timeouts.idle,
		DisableGeneralOptionsHandler: true,
	}
}

// timeouts are the server's limits; tests shorten them.
var timeouts = struct {
	readHeader, read, write, idle, answer time.Duration
}{
	readHeader: 5 * time.Second,
	read:       15 * time.Second,
	write:      20 * time.Second,
	idle:       60 * time.Second,
	// answer is how long a refusal may take to write, counted from when it
	// is written.
	answer: 5 * time.Second,
}

// newSigner builds the signer for an identity and says where its post-quantum
// key comes from. The post-quantum key is the one saved with the identity;
// only an ephemeral key, where every key lasts one run, makes one up.
func newSigner(id identity, defaultSeconds int, hybrid bool) (*signer.Signer, string, error) {
	postQuantum := pqNone
	switch {
	case id.mldsa != nil:
		postQuantum = pqSaved
	case id.source == keyEphemeral:
		// A throwaway identity gets a throwaway key of each kind: nobody
		// keeps either past this run.
		_, perRun, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
		if err != nil {
			return nil, "", fmt.Errorf("signer init failed: %w", err)
		}
		id.mldsa = perRun
		postQuantum = pqPerRun
	}
	if hybrid && postQuantum == pqNone {
		if id.source == keyFromKeystore && id.hasKeyList {
			// The reference reader gives the same answer: a key list without
			// the post-quantum key means the file was altered.
			return nil, "", fmt.Errorf("cannot add the post-quantum key for %s: identity file is damaged: "+
				"it has a key list but no post-quantum key, so it was altered. Restore it from a backup", id.did)
		}
		return nil, "", errors.New(noPQKeyFor(id.source, id.did, id.fileNamesIdentity))
	}
	s, err := signer.New(signer.Config{
		DID:                  id.did,
		Ed25519Seed:          id.seed,
		MLDSAPrivateKey:      id.mldsa,
		SLHDSA128SecretKey:   id.slhdsa128,
		DefaultExpirySeconds: defaultSeconds,
	})
	if err != nil {
		return nil, "", fmt.Errorf("signer init failed: %w", err)
	}
	return s, postQuantum, nil
}

// fatal prints a startup problem in plain words and exits.
// errSensitiveUnavailable is the startup refusal for -s / --sensitive.
var errSensitiveUnavailable = errors.New("sensitive mode is not available in this release; start the sidecar without -s/--sensitive")

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "vouch-sidecar:", err)
	fmt.Fprintln(os.Stderr, startupHelpLine(err.Error()))
	os.Exit(1)
}

// startupHelpLine is the line printed after a startup error: what to do next,
// fixed text from the help table. The exit code stays 1.
func startupHelpLine(message string) string {
	return "What to do: " + help.ForMessage("vouch-sidecar: "+message, nil)
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// envPort reads the listening port from the environment.
func envPort(name string, fallback int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 {
		fatal(fmt.Errorf("%s must be a port number from 0 to 65535", name))
	}
	return port
}

// keyChoice is what --key or VOUCH_KEY says about the signing key.
type keyChoice struct {
	path            string // a key file
	inline          string // the key itself
	kms             string // a cloud key: aws:<key> or gcp:<key version>
	ephemeral       bool   // ephemeral[:<domain>]
	ephemeralDomain string
}

// keySettings reads --key (which wins) or VOUCH_KEY.
func keySettings(keyFlag, envKey string) (keyChoice, error) {
	value, from := keyFlag, "--key"
	if strings.TrimSpace(value) == "" {
		value, from = envKey, keyEnv
	}
	if strings.TrimSpace(value) == "" {
		return keyChoice{}, nil
	}
	spec, err := parseKeySpec(value, from)
	if err != nil {
		return keyChoice{}, err
	}
	var out keyChoice
	switch spec.kind {
	case specKMS:
		out.kms = spec.value
	case specEphemeral:
		out.ephemeral, out.ephemeralDomain = true, spec.value
	case specInline:
		out.inline = spec.value
	default:
		out.path = spec.value
	}
	return out, nil
}

// modeLabel is the "mode" /health reports: "standard", as the Python and
// TypeScript sidecars report it, or "sensitive" when the -s flag wraps payload
// tokens in the ML-KEM-768 JWE vault.
func modeLabel(sensitive bool) string {
	if sensitive {
		return "sensitive"
	}
	return "standard"
}

// originList is a repeatable flag of browser origins, each matched exactly.
type originList []string

func (o *originList) String() string { return strings.Join(*o, ",") }

func (o *originList) Set(value string) error {
	for _, origin := range strings.Split(value, ",") {
		origin = strings.TrimSpace(origin)
		if origin == "" {
			continue
		}
		if origin == "*" || origin == "null" || !strings.Contains(origin, "://") {
			return fmt.Errorf("%q is not an origin; name one exactly, for example chrome-extension://<id>", origin)
		}
		*o = append(*o, origin)
	}
	return nil
}

func (o originList) set() map[string]bool {
	if len(o) == 0 {
		return nil
	}
	out := make(map[string]bool, len(o))
	for _, origin := range o {
		out[origin] = true
	}
	return out
}
