package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// What the sidecar keeps for its heartbeats across a restart: the session
// it opened last and that session's restart secret, under a lock.

// openingOf is the first heartbeat f received of session.
func openingOf(t *testing.T, f *fakeVitals, session string) map[string]any {
	t.Helper()
	received, _ := f.snapshot()
	for _, hb := range received {
		if hb["session_id"] == session && string(hb["interval_index"].(json.Number)) == "0" {
			return hb
		}
	}
	t.Fatalf("no opening of %s", session)
	return nil
}

// opens says whether secret (a canary value) is the one commitment commits to.
func opens(t *testing.T, secret, commitment string) bool {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(secret, "u"))
	if err != nil || !strings.HasPrefix(secret, "u") {
		t.Fatalf("not a canary value: %q", secret)
	}
	sum := sha256.Sum256(raw)
	return "u"+base64.RawURLEncoding.EncodeToString(sum[:]) == commitment
}

// beatWithStore runs the sidecar's heartbeats for the signer's key with the
// store in dir, until a live pass; it gives the session id and stops.
func beatWithStore(t *testing.T, s *signer.Signer, f *fakeVitals, dir string) string {
	t.Helper()
	store, err := openBeatStore(dir, s.DID())
	if err != nil {
		t.Fatal(err)
	}
	target, _ := newHTTPVitals(f.server.URL, []string{f.vitals.DID()}, nil)
	beats := newSidecarBeats(s, target, store, beatEvery, nil)
	beats.firstWait = 20 * time.Millisecond
	beats.start()
	defer beats.close()
	deadline := time.Now().Add(30 * time.Second)
	for beats.health()["lastPassAt"] == nil {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for a live pass: %v", beats.health())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return beats.health()["sessionId"].(string)
}

func TestARestartedSidecarFollowsItsLastSessionAndShowsItsSecret(t *testing.T) {
	f := newFakeVitals(t)
	s := newDIDKeySigner(t)
	dir := filepath.Join(t.TempDir(), "lineage")
	first := beatWithStore(t, s, f, dir)
	opening := openingOf(t, f, first)
	if _, ok := opening["predecessor"]; ok {
		t.Fatalf("a first run names a session before it: %v", opening["predecessor"])
	}
	key, _ := opening["sessionKey"].(string)
	commitment, _ := opening["restartCommitment"].(string)
	if !strings.HasPrefix(key, "z6Mk") || commitment == "" {
		t.Fatalf("the opening names no session key: %v", opening)
	}
	if _, ok := opening["predecessorReveal"]; ok {
		t.Fatal("a first run shows a secret")
	}

	// The restart: the new session follows the last one and shows the
	// secret its opening committed to.
	second := beatWithStore(t, s, f, dir)
	if second == first {
		t.Fatal("the restart went on in the same session")
	}
	next := openingOf(t, f, second)
	if pred, _ := next["predecessor"].(map[string]any); pred["session"] != first {
		t.Fatalf("predecessor %v, want %s", next["predecessor"], first)
	}
	shown, _ := next["predecessorReveal"].(string)
	if !opens(t, shown, commitment) {
		t.Fatal("the restart does not show the secret the last session committed to")
	}
	if next["sessionKey"] == key || next["restartCommitment"] == commitment {
		t.Fatal("the restart kept the last session's key or secret")
	}
	// Later heartbeats carry none of it, and no heartbeat shows the
	// current session's secret.
	received, _ := f.snapshot()
	for _, hb := range received {
		if string(hb["interval_index"].(json.Number)) == "0" {
			continue
		}
		for _, member := range []string{"sessionKey", "restartCommitment", "predecessorReveal"} {
			if _, ok := hb[member]; ok {
				t.Fatalf("a later heartbeat carries %s", member)
			}
		}
	}
	for _, hb := range received {
		if hb["predecessorReveal"] != nil && opens(t, hb["predecessorReveal"].(string), next["restartCommitment"].(string)) {
			t.Fatal("a heartbeat shows the current session's secret")
		}
	}
}

func TestTheRestartFileIsKeptBeforeTheOpeningIsSent(t *testing.T) {
	f := newFakeVitals(t)
	s := newDIDKeySigner(t)
	dir := filepath.Join(t.TempDir(), "lineage")
	session := beatWithStore(t, s, f, dir)
	store, err := openBeatStore(dir, s.DID())
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if store.restart == nil || store.restart.Session != session || !opens(t, store.restart.Secret, openingOf(t, f, session)["restartCommitment"].(string)) {
		t.Fatalf("kept %+v for session %s", store.restart, session)
	}
	if !strings.Contains(store.lineage, session) {
		t.Fatal("the lineage file does not name the last session")
	}
	// The folder and both files are the user's alone.
	for path, want := range map[string]os.FileMode{dir: 0o700, store.path: 0o600, store.restartPath(): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s is %v, want %v", path, info.Mode().Perm(), want)
		}
	}
}

func TestASecondProcessWithTheSameKeyGetsNoLineage(t *testing.T) {
	did := newDIDKeySigner(t).DID()
	dir := t.TempDir()
	first, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openBeatStore(dir, did); err == nil || !strings.Contains(err.Error(), "another process holds") {
		t.Fatalf("err %v", err)
	}
	first.close()
	again, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatalf("once the first lets go: %v", err)
	}
	again.close()
}

func TestARestartFileThatIsNotThisSidecarsIsNotUsed(t *testing.T) {
	did := newDIDKeySigner(t).DID()
	dir := t.TempDir()
	store, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	restart := store.restartPath()
	good := "u" + strings.Repeat("A", 43)
	// A lineage file whose last session is urn:uuid:1.
	if err := os.WriteFile(store.path, []byte(`{"did": "`+did+`", "head": "urn:uuid:1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store.close()
	for _, text := range []string{
		`{"did": "did:key:z6MkSomeoneElse", "sessions": [{"session": "urn:uuid:1", "secret": "` + good + `"}]}`,
		`not json`,
		`{"did": "` + did + `", "sessions": [{"session": "", "secret": ""}]}`,
		`{"did": "` + did + `", "sessions": [{"session": "urn:uuid:1", "secret": "uabc"}]}`,
		`{"did": "` + did + `", "sessions": [{"session": "urn:uuid:2", "secret": "` + good + `"}]}`,
	} {
		if err := os.WriteFile(restart, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := openBeatStore(dir, did)
		if err != nil {
			t.Fatal(err)
		}
		if store.restart != nil {
			t.Fatalf("used %q", text)
		}
		store.close()
	}
	// The secret of the session the lineage names is used, the older one kept beside it.
	text := `{"did": "` + did + `", "sessions": [{"session": "urn:uuid:1", "secret": "` + good + `"}, {"session": "urn:uuid:2", "secret": "u` + strings.Repeat("B", 43) + `"}]}`
	if err := os.WriteFile(restart, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err = openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if store.restart == nil || store.restart.Session != "urn:uuid:1" || store.restart.Secret != good {
		t.Fatalf("restart %+v", store.restart)
	}
}

func TestADamagedLineageFileStopsTheStartAndAStaleTempFileIsRemoved(t *testing.T) {
	did := newDIDKeySigner(t).DID()
	dir := t.TempDir()
	store, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	path := store.path
	store.close()
	stale := filepath.Join(dir, beatTempPrefix(path)+"123")
	if err := os.WriteFile(stale, []byte("a secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * staleBeatTempAge)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openBeatStore(dir, did); err == nil || !strings.Contains(err.Error(), "is damaged") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("the stale temporary file was kept")
	}
}

func TestOpeningAStoreRemovesOnlyItsOwnOldTempFiles(t *testing.T) {
	dir := t.TempDir()
	mine := newDIDKeySigner(t).DID()
	other := newDIDKeySigner(t).DID()
	otherStore, err := openBeatStore(dir, other)
	if err != nil {
		t.Fatal(err)
	}
	otherPrefix := beatTempPrefix(otherStore.path)
	otherStore.close()
	sum := sha256.Sum256([]byte(mine))
	minePrefix := beatTempPrefix(filepath.Join(dir, fmt.Sprintf("%x", sum[:])[:32]+".json"))
	if minePrefix == otherPrefix {
		t.Fatal("two DIDs share a temporary file prefix")
	}
	otherFresh := filepath.Join(dir, otherPrefix+"1")
	mineFresh := filepath.Join(dir, minePrefix+"2")
	mineOld := filepath.Join(dir, minePrefix+"3")
	for _, name := range []string{otherFresh, mineFresh, mineOld} {
		if err := os.WriteFile(name, []byte("a write in flight"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleBeatTempAge)
	if err := os.Chtimes(mineOld, old, old); err != nil {
		t.Fatal(err)
	}
	store, err := openBeatStore(dir, mine)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if beatTempPrefix(store.path) != minePrefix {
		t.Fatalf("prefix %s, want %s", beatTempPrefix(store.path), minePrefix)
	}
	for _, name := range []string{otherFresh, mineFresh} {
		if _, err := os.Stat(name); err != nil {
			t.Fatalf("%s was removed: %v", filepath.Base(name), err)
		}
	}
	if _, err := os.Stat(mineOld); !os.IsNotExist(err) {
		t.Fatal("the old temporary file was kept")
	}
	// A write uses the DID's own prefix and leaves no temporary file.
	if err := writeBeatFile(store.path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, minePrefix+"*"))
	if len(left) != 1 || left[0] != mineFresh {
		t.Fatalf("temporary files left %v", left)
	}
}

func TestATooLargeLineageFileIsRefused(t *testing.T) {
	did := newDIDKeySigner(t).DID()
	dir := t.TempDir()
	store, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	path := store.path
	store.close()
	if err := os.WriteFile(path, make([]byte, maxBeatFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openBeatStore(dir, did); err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Fatalf("err %v", err)
	}
	// The lock was let go.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	again, err := openBeatStore(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	again.close()
}

func TestALineageFileTheCoreCannotReadStopsTheStart(t *testing.T) {
	f := newFakeVitals(t)
	s := newDIDKeySigner(t)
	dir := t.TempDir()
	store, err := openBeatStore(dir, s.DID())
	if err != nil {
		t.Fatal(err)
	}
	// Another DID's lineage file.
	if err := os.WriteFile(store.path, []byte(`{"did": "did:key:z6MkSomeoneElse", "head": "urn:uuid:1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store.close()
	if store, err = openBeatStore(dir, s.DID()); err != nil {
		t.Fatal(err)
	}
	target, _ := newHTTPVitals(f.server.URL, []string{f.vitals.DID()}, nil)
	beats := newSidecarBeats(s, target, store, beatEvery, nil)
	defer beats.close()
	if err := beats.check(); err == nil || !strings.Contains(err.Error(), "cannot start") {
		t.Fatalf("err %v", err)
	}
}
