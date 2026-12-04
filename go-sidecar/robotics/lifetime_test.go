package robotics

import (
	"bytes"
	"errors"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A negative lifetime used to drop validUntil and sign an open-ended
// credential. It is refused now; zero still means "no end date".
func TestNegativeLifetimeIsRefusedInRobotics(t *testing.T) {
	did := "did:web:robot.example.com"
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	root, err := NewSoftwareRoot(bytes.Repeat([]byte{8}, 32), "")
	if err != nil {
		t.Fatal(err)
	}
	mint := func(v int) error {
		_, err := MintRobotIdentity(s, root, MintOptions{Make: "m", Model: "x", Serial: "1", ValidSeconds: v})
		return err
	}
	if err := mint(-1); !errors.Is(err, signer.ErrInvalidValidSeconds) {
		t.Fatalf("MintRobotIdentity(-1): want ErrInvalidValidSeconds, got %v", err)
	}
	if err := mint(0); err != nil {
		t.Fatalf("MintRobotIdentity(0): %v", err)
	}
	grant := func(v int) error {
		_, err := BuildAccessGrant(s, BuildAccessGrantOptions{RobotDID: did, Resource: "door", Operations: []string{"open"}, ValidSeconds: v})
		return err
	}
	for _, bad := range []int{0, -1} {
		if err := grant(bad); !errors.Is(err, signer.ErrInvalidValidSeconds) {
			t.Fatalf("BuildAccessGrant(%d): want ErrInvalidValidSeconds, got %v", bad, err)
		}
	}
	if err := grant(60); err != nil {
		t.Fatalf("BuildAccessGrant(60): %v", err)
	}
}
