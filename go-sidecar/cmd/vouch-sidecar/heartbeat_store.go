package main

// What the sidecar keeps on disk for its heartbeats, so a restart goes on
// from its last session.
//
// Two files in the key store's lineage folder (~/.vouch/keys/lineage), named
// from the sidecar's DID the way the Python reference names them:
//
//   - <name>.json, the lineage file: the session the sidecar opened last and
//     its first heartbeat. The core writes its text. The next session names
//     the last one as the session it follows.
//   - <name>.restart, the current session's restart secret. Its first
//     heartbeat signed a commitment to it and no heartbeat shows it. After a
//     restart the new session's first heartbeat shows it, so the vitals
//     service knows the same holder goes on and gives the new session job
//     passes at once. A copy of the key alone does not have it.
//
// Both are written, synced and moved into place before the heartbeat they
// belong to is sent. The folder is the user's alone (0700), and each file
// too (0600). A lock on <name>.json.lock, the same lock the Python
// reference takes, keeps a second process with the same key from running
// heartbeat sessions beside this one.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// maxBeatFileBytes is the largest lineage or restart file read.
const maxBeatFileBytes = 1 << 20

// beatStore holds the sidecar's lineage under its lock.
type beatStore struct {
	did     string
	path    string
	lock    *os.File
	lineage string
	restart *signer.HeartbeatRestart
	// kept are the restart secrets in the restart file, newest last.
	kept []signer.HeartbeatRestart
}

// restartFile is the restart file's content: the restart secrets of the
// last two sessions, newest last. The one before stays until the lineage
// file names the newer session, so a crash between the two writes still
// finds the secret of the session the lineage names. A secret of a session
// that came after is shown in that session's first heartbeat, so keeping it
// gives nothing away.
type restartFile struct {
	DID      string                    `json:"did"`
	Sessions []signer.HeartbeatRestart `json:"sessions"`
}

// keptRestarts is how many restart secrets the restart file holds.
const keptRestarts = 2

// canaryValue reports whether text is 'u' and 43 base64url letters (32 bytes).
func canaryValue(text string) bool {
	if len(text) != 44 || text[0] != 'u' {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(text[1:])
	return err == nil && len(raw) == 32
}

// openBeatStore takes the lock of did's lineage in dir and reads what the
// last run kept. It fails when another process holds the lock.
func openBeatStore(dir, did string) (*beatStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("could not make the heartbeat folder %s: %w", dir, err)
	}
	sum := sha256.Sum256([]byte(did))
	path := filepath.Join(dir, hex.EncodeToString(sum[:])[:32]+".json")
	lock, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("could not open the heartbeat lock %s: %w", path+".lock", err)
	}
	if err := tryLockFile(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("another process holds the heartbeat lineage of %s: two programs with one key "+
			"would fork its session chain, so this sidecar does not start; stop the other one first", did)
	}
	s := &beatStore{did: did, path: path, lock: lock}
	// A temporary file a crash left behind may hold a restart secret. Only
	// this DID's own temporary files are removed, and only old ones: the
	// folder is shared, and another DID's sidecar may be writing its own.
	if left, err := filepath.Glob(filepath.Join(dir, beatTempPrefix(path)+"*")); err == nil {
		for _, name := range left {
			if info, err := os.Lstat(name); err == nil && time.Since(info.ModTime()) > staleBeatTempAge {
				_ = os.Remove(name)
			}
		}
	}
	if s.lineage, err = readBeatFile(path); err != nil {
		s.close()
		return nil, err
	}
	var lineage struct {
		Head string `json:"head"`
	}
	if s.lineage != "" && json.Unmarshal([]byte(s.lineage), &lineage) != nil {
		s.close()
		return nil, fmt.Errorf("the heartbeat lineage file %s is damaged; move it away to start a new line "+
			"(the vitals service then waits for the last session to end before it gives job passes)", path)
	}
	text, err := readBeatFile(s.restartPath())
	if err != nil {
		s.close()
		return nil, err
	}
	var kept restartFile
	// A restart file that cannot be read, or is another DID's, is not used,
	// nor a secret in it that is not well formed: the new session then
	// waits for the last one to end before it gets job passes, as after a
	// restart that kept nothing.
	if text != "" && json.Unmarshal([]byte(text), &kept) == nil && kept.DID == did {
		for _, r := range kept.Sessions {
			if r.Session != "" && len(r.Session) <= signer.HeartbeatMaxSessionLength && canaryValue(r.Secret) {
				s.kept = append(s.kept, r)
			}
		}
		s.kept = s.kept[max(0, len(s.kept)-keptRestarts):]
	}
	for i := range s.kept {
		if s.kept[i].Session == lineage.Head {
			r := s.kept[i]
			s.restart = &r
		}
	}
	return s, nil
}

func (s *beatStore) restartPath() string {
	return strings.TrimSuffix(s.path, ".json") + ".restart"
}

func readBeatFile(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("could not read %s: %w", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBeatFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("could not read %s: %w", path, err)
	}
	if len(raw) > maxBeatFileBytes {
		return "", fmt.Errorf("%s is larger than 1 MiB", path)
	}
	return string(raw), nil
}

// save keeps what a restart needs: the restart secret first, then the
// lineage file. It is HeartbeatOptions.Save.
func (s *beatStore) save(saved signer.HeartbeatSaved) error {
	if saved.Restart.Secret != "" {
		kept := s.kept
		if len(kept) == 0 || kept[len(kept)-1] != saved.Restart {
			kept = append(append([]signer.HeartbeatRestart(nil), kept...), saved.Restart)
			kept = kept[max(0, len(kept)-keptRestarts):]
		}
		text, err := json.Marshal(restartFile{DID: s.did, Sessions: kept})
		if err != nil {
			return err
		}
		if err := writeBeatFile(s.restartPath(), text); err != nil {
			return err
		}
		s.kept = kept
	}
	if saved.Lineage != "" {
		if err := writeBeatFile(s.path, []byte(saved.Lineage)); err != nil {
			return err
		}
	}
	return nil
}

// staleBeatTempAge is how old a temporary file must be before a new start
// removes it. A write takes far less, so no live writer still owns it.
const staleBeatTempAge = 10 * time.Minute

// beatTempPrefix is the name prefix of the temporary files written for
// path. It carries the DID's file stem, so each DID sweeps only its own.
func beatTempPrefix(path string) string {
	base := filepath.Base(path)
	return ".beat-" + strings.TrimSuffix(base, filepath.Ext(base)) + "-"
}

// writeBeatFile writes text to path through a temporary file in the same
// folder, synced, so a crash leaves the old file or the new one.
func writeBeatFile(path string, text []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, beatTempPrefix(path)+"*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(text); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	syncFolder(dir)
	return nil
}

// close lets go of the lock.
func (s *beatStore) close() {
	if s == nil || s.lock == nil {
		return
	}
	unlockFile(s.lock)
	s.lock.Close()
	s.lock = nil
}
