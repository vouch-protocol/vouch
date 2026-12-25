package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
)

// The desktop options: what the separate signing daemon (vouch-bridge) used
// to do, folded into the sidecar. They are set in the policy file and are all
// off by default.
//
//   - network.allowedOrigins names the browser origins (for example the extension's
//     chrome-extension://<id>) that may call the sidecar. A request with any
//     other Origin header is refused before it runs, and a request from an
//     allowed origin must carry the token on every endpoint. With an origin
//     allowed and no VOUCH_SIDECAR_TOKEN set, the sidecar makes a token once
//     and saves it in ~/.vouch/sidecar-token, readable only by you.
//   - signing.consent asks the person at the machine before signing: "always" asks
//     every time, "first-use" asks once per caller (each browser origin, and
//     local programs together) while the sidecar runs, "never" (the default)
//     does not ask. The question names the origin from the browser's Origin
//     header, never from the request body. With no way to ask, the answer is
//     no.
//   - POST /sign/content signs a piece of text for the browser extension. It
//     exists only with signing.consent on, so nothing signs free text unasked.

const (
	consentNever    = "never"
	consentFirstUse = "first-use"
	consentAlways   = "always"
)

// localProgram names a request without an Origin header in a consent prompt.
const localProgram = "local program (no browser origin)"

// tokenFileName is where a token made for browser callers is saved.
const tokenFileName = "sidecar-token"

// consentTimeout is how long a consent question waits for an answer.
const consentTimeout = 2 * time.Minute

// maxContentBytes bounds the text /sign/content signs.
const maxContentBytes = 64 << 10

// asker asks the person at the machine one yes-or-no question.
type asker interface {
	Ask(ctx context.Context, title, question string) bool
}

// What a consent question is for. First-use approval of one never covers
// another: approving an action credential does not let the same caller
// issue grants or sign text.
const (
	consentForCredential = "credential"
	consentForGrant      = "grant"
	consentForContent    = "content"
)

// consentPolicy decides when to ask.
type consentPolicy struct {
	mode string
	ask  asker

	// mu keeps to one question at a time, and guards approved.
	mu sync.Mutex
	// approved holds the callers approved once, in first-use mode, per kind
	// of request ("" is a local program).
	approved map[string]bool
}

// on reports whether the sidecar asks at all.
func (c *consentPolicy) on() bool { return c != nil && c.mode != consentNever && c.mode != "" }

// approve asks before signing a request of this kind for origin, unless the
// mode lets it through. Free text (consentForContent) is asked about every
// time, in first-use mode too: its signature can say anything.
//
// In first-use mode a yes is remembered only when the caller calls signed,
// once the signature has been made. A request that fails after the person
// said yes leaves nothing behind, so the next request asks again.
func (c *consentPolicy) approve(ctx context.Context, kind, origin, question string) (ok bool, signed func()) {
	nothing := func() {}
	if !c.on() {
		return true, nothing
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	remember := c.mode == consentFirstUse && kind != consentForContent
	key := kind + "\x00" + origin
	if remember && c.approved[key] {
		return true, nothing
	}
	ctx, cancel := context.WithTimeout(ctx, consentTimeout)
	defer cancel()
	who := origin
	if who == "" {
		who = localProgram
	}
	if remember {
		what := "action credentials"
		if kind == consentForGrant {
			what = "grants"
		}
		question += "\n\nApproving lets this caller sign " + what + " without asking again until the sidecar stops."
	}
	yes := c.ask.Ask(ctx, "Vouch Protocol signature request", "From: "+who+"\n\n"+question)
	if !yes || !remember {
		return yes, nothing
	}
	return true, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.approved == nil {
			c.approved = map[string]bool{}
		}
		c.approved[key] = true
	}
}

// checkConsentMode checks signing.consent (the policy loader already allows
// only these values).
func checkConsentMode(mode string) error {
	switch mode {
	case consentNever, consentFirstUse, consentAlways:
		return nil
	}
	return fmt.Errorf("signing.consent must be never, first-use or always, not %q", mode)
}

// guardOrigin refuses a browser origin that is not allowed, before the
// request runs, answers CORS preflights from allowed ones, and requires the
// token from every browser caller. CORS alone only hides a response from a
// page; it does not stop the request, so the origin is checked here.
func (h *handler) guardOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if len(origins) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		origin := origins[0]
		if len(origins) > 1 || !h.cfg.allowedOrigins[origin] {
			h.refuse(w, r, http.StatusForbidden, "origin not allowed")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if h.cfg.token == "" || !h.authorized(r) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			h.refuse(w, r, http.StatusUnauthorized, "a valid bearer token is required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// intentQuestion is what the consent question says about an intent.
func intentQuestion(intent map[string]any) string {
	return fmt.Sprintf("Sign this action as your agent?\n\nAction: %s\nTarget: %s\nResource: %s",
		clip(fmt.Sprint(intent["action"])), clip(fmt.Sprint(intent["target"])), clip(fmt.Sprint(intent["resource"])))
}

// grantQuestion is what the consent question says about a grant: who gets
// the authority, what it covers and for how long.
func grantQuestion(intent map[string]any, validSeconds int) string {
	return fmt.Sprintf("Grant authority to: %s\n\nAction: %s\nTarget: %s\nResource: %s\nValid for: %s",
		clip(fmt.Sprint(intent["delegatee"])), clip(fmt.Sprint(intent["action"])),
		clip(fmt.Sprint(intent["target"])), clip(fmt.Sprint(intent["resource"])),
		(time.Duration(validSeconds) * time.Second).String())
}

// signContent signs a piece of text for the browser extension, after asking.
// The signature covers the JCS form of {content, content_hash, origin,
// timestamp}, so the origin the person approved is part of what is signed.
func (h *handler) signContent(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.consent.on() {
		h.refuse(w, r, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		h.refuse(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		h.refuse(w, r, http.StatusUnauthorized, "a valid bearer token is required")
		return
	}
	if !h.signer.HoldsPrivateKey() {
		h.refuse(w, r, http.StatusBadRequest, "content signing needs the private key in this process")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		h.refuse(w, r, http.StatusRequestEntityTooLarge, "the request is too large")
		return
	}
	top, problem := decodeSignBody(body)
	if problem != "" {
		h.refuse(w, r, http.StatusBadRequest, problem)
		return
	}
	for name := range top {
		if name != "content" {
			h.refuse(w, r, http.StatusBadRequest, fmt.Sprintf(
				"unknown field in the request: %q; a content request carries content only "+
					"(the origin comes from the browser's Origin header)", name))
			return
		}
	}
	var content string
	if raw, ok := top["content"]; !ok || json.Unmarshal(raw, &content) != nil || content == "" {
		h.refuse(w, r, http.StatusBadRequest, "content must be non-empty text")
		return
	}
	if len(content) > maxContentBytes || !utf8.ValidString(content) {
		h.refuse(w, r, http.StatusBadRequest, "content must be valid text of at most 64 KiB")
		return
	}
	if why := revokedRefusal(h.cfg.policy, h.cfg.did, nil, nil); why != "" {
		h.refuse(w, r, http.StatusForbidden, why)
		return
	}
	origin := r.Header.Get("Origin")
	sum := sha256.Sum256([]byte(content))
	contentHash := hex.EncodeToString(sum[:])
	preview := content
	if len(preview) > 300 {
		preview = strings.ToValidUTF8(preview[:300], "") + "..."
	}
	if ok, _ := h.cfg.consent.approve(r.Context(), consentForContent, origin, "Sign this text?\n\n"+preview+"\n\nSHA-256: "+contentHash); !ok {
		h.refuse(w, r, http.StatusForbidden, "signature request denied by user")
		return
	}
	shown := origin
	if shown == "" {
		shown = localProgram
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload, err := jcs.Canonicalize(map[string]any{
		"content": content, "content_hash": contentHash, "origin": shown, "timestamp": timestamp,
	})
	if err != nil {
		h.refuse(w, r, http.StatusBadRequest, "content cannot be signed")
		return
	}
	signature, err := h.signer.SignBytes(payload)
	if err != nil {
		h.refuse(w, r, http.StatusInternalServerError, "signing failed")
		return
	}
	h.lastSigned.Store(time.Now().UnixNano())
	writeJSON(w, map[string]any{
		"signature":    base64.StdEncoding.EncodeToString(signature),
		"public_key":   base64.StdEncoding.EncodeToString(h.signer.PublicKeyEd25519()),
		"did":          h.cfg.did,
		"origin":       shown,
		"timestamp":    timestamp,
		"content_hash": contentHash,
	})
}

// verifyContentSignature checks a /sign/content answer against its content
// (for tests and for anyone checking one by hand).
func verifyContentSignature(content string, answer map[string]any) bool {
	sum := sha256.Sum256([]byte(content))
	payload, err := jcs.Canonicalize(map[string]any{
		"content": content, "content_hash": hex.EncodeToString(sum[:]),
		"origin": answer["origin"], "timestamp": answer["timestamp"],
	})
	if err != nil {
		return false
	}
	public, err1 := base64.StdEncoding.DecodeString(fmt.Sprint(answer["public_key"]))
	signature, err2 := base64.StdEncoding.DecodeString(fmt.Sprint(answer["signature"]))
	if err1 != nil || err2 != nil || len(public) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(public, payload, signature)
}

// tokenFromFile returns the token saved in dir/sidecar-token, making and
// saving one (readable only by its owner) when there is none.
func tokenFromFile(dir string) (string, string, error) {
	path := paths.Join(dir, tokenFileName)
	saved, err := readTokenFile(path)
	var private *privateFileError
	switch {
	case err == nil:
		if token := strings.TrimSpace(string(saved)); token != "" {
			return token, path, nil
		}
	case errors.As(err, &private):
		return "", "", tokenFileProblem(path, private)
	case !errors.Is(err, os.ErrNotExist):
		return "", "", fmt.Errorf("cannot read %s: %w", path, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("cannot save the token in %s: %w", path, err)
	}
	defer file.Close()
	if _, err := file.WriteString(token + "\n"); err != nil {
		return "", "", err
	}
	return token, path, nil
}

// maxTokenFileBytes bounds what is read from the token file.
const maxTokenFileBytes = 4096

// readTokenFile opens the token file (links on the way owned by this user
// or root), without following a link or blocking, and checks the open file
// before reading it: a regular file owned by this user that only its owner
// can reach.
func readTokenFile(path string) ([]byte, error) {
	target, err := resolvePrivateLinks(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(target, os.O_RDONLY|noFollowFlags, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, &privateFileError{problem: privateFileNotRegular}
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkOpenedPrivateFile(info); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(file, maxTokenFileBytes))
}

// tokenFileProblem says why the token file at path is not used.
func tokenFileProblem(path string, private *privateFileError) error {
	switch private.problem {
	case privateFileReadable:
		return fmt.Errorf("%s can be read by other users; make it private with chmod 600", path)
	case privateFileWritable:
		return fmt.Errorf("%s can be changed by other users; make it private with chmod 600", path)
	case privateFileNotOwned:
		return fmt.Errorf("%s is owned by another user, so it is not used", path)
	case privateFileFromRoot:
		return fmt.Errorf("%s belongs to root and its permissions are too open, so it is not used; give it to your user (chown) and run chmod 600 on it", path)
	case privateFileLinkNotOwned:
		return fmt.Errorf("the link %s is owned by another user, so it is not used", path)
	}
	return fmt.Errorf("%s is not a regular file, so it is not used", path)
}

// osAsker asks with the desktop's own dialog, or on the terminal when there
// is no dialog to show. With neither, the answer is no.
type osAsker struct{}

func (osAsker) Ask(ctx context.Context, title, question string) bool {
	if yes, asked := askWithDialog(ctx, title, question); asked {
		return yes
	}
	if yes, asked := askOnTerminal(ctx, title, question); asked {
		return yes
	}
	return false
}

// askWithDialog shows a yes-or-no dialog. asked is false when no dialog tool
// is available. The question travels as an argument or an environment value,
// never as script text.
func askWithDialog(ctx context.Context, title, question string) (yes, asked bool) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "osascript",
			"-e", "on run argv",
			"-e", `display dialog (item 2 of argv) with title (item 1 of argv) buttons {"Deny", "Approve"} default button "Deny" cancel button "Deny"`,
			"-e", "end run", title, question)
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			`Add-Type -AssemblyName System.Windows.Forms; `+
				`$r = [System.Windows.Forms.MessageBox]::Show($env:VOUCH_CONSENT_TEXT, $env:VOUCH_CONSENT_TITLE, 'YesNo', 'Question', 'Button2'); `+
				`if ($r -eq 'Yes') { exit 0 } else { exit 1 }`)
		cmd.Env = append(os.Environ(), "VOUCH_CONSENT_TEXT="+question, "VOUCH_CONSENT_TITLE="+title)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return false, false
		}
		if path, err := exec.LookPath("zenity"); err == nil {
			cmd = exec.CommandContext(ctx, path, "--question", "--no-markup", "--title", title,
				"--text", question, "--ok-label", "Approve", "--cancel-label", "Deny")
		} else if path, err := exec.LookPath("kdialog"); err == nil {
			cmd = exec.CommandContext(ctx, path, "--title", title, "--yesno", question)
		} else {
			return false, false
		}
	}
	if _, err := exec.LookPath(cmd.Path); err != nil && !filepath.IsAbs(cmd.Path) {
		return false, false
	}
	return cmd.Run() == nil, true
}

// askOnTerminal asks on the controlling terminal, if there is one.
func askOnTerminal(ctx context.Context, title, question string) (yes, asked bool) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, false
	}
	defer tty.Close()
	fmt.Fprintf(tty, "\n=== %s ===\n%s\nApprove? [y/N] ", title, question)
	answer := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, _ := tty.Read(buf)
		answer <- strings.ToLower(strings.TrimSpace(string(buf[:n])))
	}()
	select {
	case a := <-answer:
		return a == "y" || a == "yes", true
	case <-ctx.Done():
		fmt.Fprintln(tty, "\n(no answer in time: denied)")
		return false, true
	}
}
