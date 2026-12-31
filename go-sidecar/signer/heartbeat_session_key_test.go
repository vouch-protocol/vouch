package signer

// A heartbeat session with a session key and a kept lineage
// (NewSignerHeartbeatSessionWith): what it saves, and when.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// countingTarget counts the heartbeats it is sent and answers with v.
type countingTarget struct {
	v    *Vitals
	sent int
}

func (c *countingTarget) DID() string { return c.v.DID() }

func (c *countingTarget) Answer(heartbeat any) (map[string]any, error) {
	c.sent++
	return c.v.Answer(heartbeat)
}

func newCountingTarget(t *testing.T) *countingTarget {
	t.Helper()
	id, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVitals(id)
	if err != nil {
		t.Fatal(err)
	}
	return &countingTarget{v: v}
}

func TestAHeartbeatIsNotSentUntilWhatARestartNeedsIsSaved(t *testing.T) {
	target := newCountingTarget(t)
	var saved []HeartbeatSaved
	fail := true
	lineage := ""
	session, err := NewSignerHeartbeatSessionWith(didKeySigner(t), HeartbeatOptions{
		SessionKey: true,
		Lineage:    &lineage,
		Save: func(s HeartbeatSaved) error {
			if fail {
				return errors.New("the disk is full")
			}
			saved = append(saved, s)
			return nil
		},
	}, target.DID())
	if err != nil {
		t.Fatal(err)
	}
	sent := session.Send(target, false)
	if target.sent != 0 || sent.Heartbeat != nil || !strings.Contains(sent.Problem, "could not be saved") {
		t.Fatalf("sent %d, %+v", target.sent, sent)
	}
	// Nothing moved: the next try sends the session's first heartbeat.
	fail = false
	sent = session.Send(target, sent.Resend)
	if sent.LivePass == nil || target.sent != 1 {
		t.Fatalf("sent %d, %+v", target.sent, sent)
	}
	if fmt.Sprint(sent.Heartbeat["interval_index"]) != "0" {
		t.Fatalf("interval %v", sent.Heartbeat["interval_index"])
	}
	if len(saved) != 1 {
		t.Fatalf("saved %d times", len(saved))
	}
	got := saved[0]
	if got.Restart.Session != session.SessionID() || got.Restart.Secret == "" || !strings.Contains(got.Lineage, session.SessionID()) {
		t.Fatalf("saved %+v", got)
	}
	if session.SessionKey() == "" || sent.Heartbeat["sessionKey"] != session.SessionKey() {
		t.Fatalf("session key %q, sent %v", session.SessionKey(), sent.Heartbeat["sessionKey"])
	}
	// The secret itself is never sent.
	if strings.Contains(string(mustJSON(t, sent.Heartbeat)), got.Restart.Secret) {
		t.Fatal("the heartbeat shows the restart secret")
	}
	// The next heartbeat saves the lineage once more (the vitals service
	// confirmed the first). After that nothing a restart needs changes, and
	// nothing is saved again.
	for i := 0; i < 3; i++ {
		if sent := session.Send(target, false); sent.LivePass == nil {
			t.Fatalf("%+v", sent)
		}
	}
	if len(saved) != 2 || saved[1].Restart != got.Restart {
		t.Fatalf("saved %d times: %+v", len(saved), saved)
	}
}

func TestARestartFromAnotherSessionShowsNoSecret(t *testing.T) {
	target := newCountingTarget(t)
	lineage := ""
	session, err := NewSignerHeartbeatSessionWith(didKeySigner(t), HeartbeatOptions{
		SessionKey: true,
		Lineage:    &lineage,
		Restart:    &HeartbeatRestart{Session: "urn:uuid:00000000-0000-4000-8000-000000000001", Secret: "u" + strings.Repeat("A", 43)},
	}, target.DID())
	if err != nil {
		t.Fatal(err)
	}
	// An empty lineage names no session before this one, so the kept
	// secret is not shown.
	heartbeat, err := session.Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := heartbeat["predecessorReveal"]; ok {
		t.Fatal("a secret of a session this one does not follow was shown")
	}
}

func TestWithoutOptionsASessionNamesNoSessionKey(t *testing.T) {
	target := newCountingTarget(t)
	session, err := NewSignerHeartbeatSession(didKeySigner(t), target.DID())
	if err != nil {
		t.Fatal(err)
	}
	heartbeat, err := session.Build()
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"sessionKey", "restartCommitment", "predecessorReveal"} {
		if _, ok := heartbeat[member]; ok {
			t.Fatalf("%s sent", member)
		}
	}
	if session.SessionKey() != "" {
		t.Fatal("a session key without the option")
	}
}
