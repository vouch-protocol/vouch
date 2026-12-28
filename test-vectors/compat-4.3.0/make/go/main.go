// What the Go signer of 4.3.0 makes: credentials, grants, sub-grants and
// status lists, with one proof and with both.
//
//	git archive py-v4.3.0 go-sidecar core | tar -x -C /tmp/go430
//	mkdir /tmp/go430/go-sidecar/cmd/artifacts && cp main.go /tmp/go430/go-sidecar/cmd/artifacts/
//	cd /tmp/go430/go-sidecar && ./build-native.sh && go run ./cmd/artifacts > go.artifacts.json
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const statusURL = "https://company.example/status/agents"
const day = 86400

type object = map[string]any

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return v
}

func party(did string) *signer.Signer {
	seed := make([]byte, 32)
	must(rand.Read(seed))
	if did == "" {
		named := must(signer.New(signer.Config{DID: "did:web:x.example", Ed25519Seed: seed}))
		did = "did:key:" + must(named.PublicKeyMultikey())
	}
	return must(signer.New(signer.Config{DID: did, Ed25519Seed: seed}))
}

func keys(s *signer.Signer) object {
	return object{
		"did":     s.DID(),
		"ed25519": must(s.PublicKeyMultikey()),
		"mldsa44": must(s.PublicKeyMLDSA44Multikey()),
	}
}

func grant(issuer, to *signer.Signer, both, slot bool, parent object, resource string) object {
	opts := signer.SignOptions{
		Intent: object{
			"action": "read", "target": "files", "resource": resource, "delegatee": to.DID(),
		},
		ValidSeconds:     day,
		ParentCredential: parent,
	}
	if slot {
		opts.CredentialStatus = must(signer.BuildStatusListEntry(signer.BuildStatusListEntryOptions{
			StatusListCredential: statusURL, StatusListIndex: 0,
		}))
	}
	if both {
		return must(issuer.SignHybrid(opts))
	}
	return must(issuer.Sign(opts))
}

func intent() object {
	return object{"action": "read", "target": "files", "resource": "reports/q3"}
}

func call(agent *signer.Signer, chain ...object) object {
	opts := signer.SignOptions{Intent: intent()}
	if len(chain) == 1 {
		opts.ParentCredential = chain[0]
	} else {
		opts.ParentChain = chain
	}
	return must(agent.Sign(opts))
}

func signedList(issuer *signer.Signer, both, cancelled bool) object {
	list := must(signer.NewStatusList(statusURL, "", 0))
	if cancelled {
		must(0, list.Revoke(0))
	}
	body := must(signer.BuildStatusListCredential(signer.BuildStatusListCredentialOptions{
		IssuerDID: issuer.DID(), StatusList: list,
	}))
	if both {
		return must(issuer.AttachHybridProof(body))
	}
	return must(issuer.AttachProof(body))
}

func main() {
	company, web := party(""), party("did:web:company.example")
	agent, helper := party(""), party("")
	made := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	first := grant(company, agent, false, false, nil, "reports")
	out := object{
		"producer": "go-sidecar/signer 4.3.0 (source tag py-v4.3.0)",
		"made":     made,
		"company":  keys(company),
		"web":      keys(web),
		"agent":    keys(agent),
		"credentials": object{
			"call":          call(agent),
			"callBoth":      must(agent.SignHybrid(signer.SignOptions{Intent: intent()})),
			"keyGrant":      call(agent, first),
			"keySubGrant":   call(helper, first, grant(agent, helper, false, false, first, "reports/q3")),
			"keyGrantBoth":  call(agent, grant(company, agent, true, false, nil, "reports")),
			"keyStatus":     call(agent, grant(company, agent, false, true, nil, "reports")),
			"keyStatusBoth": call(agent, grant(company, agent, true, true, nil, "reports")),
			"webGrant":      call(agent, grant(web, agent, false, false, nil, "reports")),
			"webGrantBoth":  call(agent, grant(web, agent, true, false, nil, "reports")),
			"webStatusBoth": call(agent, grant(web, agent, true, true, nil, "reports")),
		},
		"lists": object{
			"key":          signedList(company, false, false),
			"keyCancelled": signedList(company, false, true),
			"keyBoth":      signedList(company, true, false),
			"web":          signedList(web, false, false),
			"webBoth":      signedList(web, true, false),
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	must(0, enc.Encode(out))
}
