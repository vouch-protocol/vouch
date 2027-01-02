// Command delegate hands a second agent a smaller permission than the first
// one has, checks the handed-over chain, and shows a request that is refused.
//
// Run it from go-sidecar with:
//
//	go run ./examples/delegate
package main

import (
	"fmt"
	"log"

	"github.com/cloudflare/circl/sign"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	// Two identities, kept in memory only. The boss may read all of "reports".
	boss, err := signer.NewAgentIdentity("")
	if err != nil {
		log.Fatal(err)
	}
	helper, err := signer.NewAgentIdentity("")
	if err != nil {
		log.Fatal(err)
	}

	// The agent line names both of the helper's public keys.
	helperLine, err := helper.AgentLine()
	if err != nil {
		log.Fatal(err)
	}

	// The boss hands over one report, not all of "reports". A grant covers
	// everything under its resource, so it is written without "*".
	chain, err := boss.Delegate(signer.DelegateOptions{
		To:       helperLine,
		Action:   "read",
		Target:   "files",
		Resource: "reports/q3",
	})
	if err != nil {
		log.Fatal(err)
	}

	// A did:key names only the Ed25519 key, so whoever checks the boss's grant
	// also needs the boss's ML-DSA public key, for the post-quantum proof.
	bossMLDSA, err := boss.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		log.Fatal(err)
	}
	grantKeys := signer.GrantKeys{Keys: map[string]signer.GuardKey{
		boss.DID(): {MLDSA: bossMLDSA},
	}}

	// The helper acts under the chain it was handed.
	action, err := helper.Sign(signer.SignOptions{
		Action:      "read",
		Target:      "files",
		Resource:    "reports/q3",
		ParentChain: chain,
		GrantKeys:   grantKeys,
	})
	if err != nil {
		log.Fatal(err)
	}

	// The verifier trusts the boss to start a chain. The grant names the
	// helper's keys, so only the boss's keys are given here.
	result := signer.VerifyDelegatedChain(
		append(chain, action),
		signer.VerifyDelegatedChainOptions{
			TrustedRoot: map[string][]byte{boss.DID(): boss.PublicKey()},
			MLDSAKeys:   map[string]sign.PublicKey{boss.DID(): boss.Signer().PublicKeyMLDSA()},
		},
	)
	if !result.OK {
		log.Fatalf("the chain did not verify: %s", result.Reason)
	}
	intent := result.Leaf.Intent
	fmt.Printf("allowed: the helper may %s %s on %s\n", intent["action"], intent["resource"], intent["target"])

	// The helper asks for all of "reports", which is more than it was given.
	_, err = helper.Sign(signer.SignOptions{
		Action:      "read",
		Target:      "files",
		Resource:    "reports",
		ParentChain: chain,
		GrantKeys:   grantKeys,
	})
	if err == nil {
		log.Fatal("the helper signed for more than it was given")
	}
	fmt.Printf("refused: %s\n", err)
}
