// Package media signs and checks media: records beside a file, covenants, and
// who made what.
//
// Your program opens files and decodes pictures and sound. The core signs and
// checks the bytes it is given, and never decodes a codec. Every function
// takes the request's members, with the same names in every Vouch Protocol
// SDK, and gives back the core's answer. "now" is the current time unless you
// give it.
package media

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/rulesreq"
)

// Members is a rule's request members, or its answer.
type Members = rulesreq.Members

func run(fn string, members Members, needsNow bool) (Members, error) {
	return rulesreq.Run(core.MediaRules, rulesreq.Request(fn, members, needsNow, nil))
}

func runBytes(request Members, data []byte) (Members, error) {
	return rulesreq.Answer(core.MediaBytes(request, data))
}

// ComputeFileDigest is the SHA-256 digest of a file's bytes, as a record holds
// it.
func ComputeFileDigest(data []byte) (string, error) {
	answer, err := runBytes(Members{"fn": "fileDigest"}, data)
	if err != nil {
		return "", err
	}
	digest, ok := answer["digest"].(string)
	if !ok {
		return "", errors.New("the core gave no digest")
	}
	return digest, nil
}

// SignImageNative signs a file and gives the record that goes beside it.
// members takes "did", "displayName" and, as you like, "email", "claim"
// ("captured", "signed" or "shared"), "exif", "parent" (the record text, for
// "shared"), "credentialType" and "credentials".
//
// The record carries two signatures by default (new in 5.1.0), Ed25519 and
// ML-DSA: give the signer's ML-DSA key too, as "mldsaSecretKey" and
// "mldsaPublicKey" (standard base64 of the raw key bytes). "postQuantum":
// false signs with the Ed25519 key alone.
func SignImageNative(data, seed []byte, members Members) (Members, error) {
	digest, err := ComputeFileDigest(data)
	if err != nil {
		return nil, err
	}
	all := Members{}
	maps.Copy(all, members)
	all["seedB64"] = base64.StdEncoding.EncodeToString(seed)
	all["fileDigest"] = digest
	return run("recordSign", all, true)
}

// FinishImageNative adds a signature made elsewhere to the record SignImageNative's
// rule gave for a public key.
func FinishImageNative(members Members) (Members, error) {
	return run("recordFinish", members, false)
}

// Host is what only your program can do while a record is checked. With
// neither function, a did:key signer of a format 3.2 record is checked offline.
type Host struct {
	// PixelDigest gives the pixel digest of an older record (format 3 or 2)
	// from the frames your codec decoded. "" means it could not be had.
	PixelDigest func(version int) string
	// FetchDocument gives the DID document of a did:web signer, or nil.
	FetchDocument func(did string) any
}

// VerifyImageNative checks the record that goes beside data. members takes
// "publicKey" to pin the signer's key, "mldsaPublicKey" for the signer's ML-DSA
// key (a "u" Multikey), which a record needs by default, and "minVersion".
// "requirePostQuantum": false reads a record with one signature, made with
// 5.0.0 or older. The answer has "valid",
// "reason", "did", "claimed", "keySource" and "warning".
func VerifyImageNative(data []byte, record string, members Members, host Host) (Members, error) {
	request := rulesreq.Request("recordStep", members, true, nil)
	request["record"] = record
	request["canFetch"] = host.FetchDocument != nil
	digests, documents := Members{}, Members{}
	for range 16 {
		request["answers"] = Members{"digests": digests, "documents": documents}
		answer, err := rulesreq.Run(core.MediaRules, request)
		if err != nil || answer["next"] != "need" {
			return answer, err
		}
		if version, ok := answer["digest"].(float64); ok {
			var digest any
			if version == 4 {
				if digest, err = ComputeFileDigest(data); err != nil {
					return nil, err
				}
			} else if host.PixelDigest != nil {
				if got := host.PixelDigest(int(version)); got != "" {
					digest = got
				}
			}
			digests[fmt.Sprint(int(version))] = digest
		}
		wanted, _ := answer["documents"].([]any)
		for _, item := range wanted {
			did, _ := item.(string)
			var document any
			if host.FetchDocument != nil {
				document = host.FetchDocument(did)
			}
			documents[did] = document
		}
	}
	return nil, errors.New("the check did not finish")
}

// VerifyMediaChain gives the chain of shares a list of record texts forms
// ("records").
func VerifyMediaChain(members Members) (Members, error) { return run("chain", members, false) }

// SuggestClaim is the claim the camera facts in "exif" suggest.
func SuggestClaim(members Members) (Members, error) { return run("suggestClaim", members, true) }

// GenerateVerifyShortlink is the short link of a signed file, and where to draw
// its code.
func GenerateVerifyShortlink(members Members) (Members, error) { return run("badge", members, false) }

// SignInferenceProvenance signs what made an output ("seedB64", "output",
// "modelWeightsHash" or "chunks"), with "mldsaSecretKey" and "mldsaPublicKey"
// for the second signature, or "postQuantum": false for one.
func SignInferenceProvenance(members Members) (Members, error) {
	return run("provenanceSign", members, true)
}

// VerifyInferenceProvenance checks a statement's signature ("credential",
// "publicKey", "mldsaPublicKey", "chunks").
func VerifyInferenceProvenance(members Members) (Members, error) {
	return run("provenanceVerify", members, false)
}

// CheckReplay checks whether an output made again fits a signed statement.
func CheckReplay(members Members) (Members, error) { return run("replayCheck", members, false) }

// OutputDigest is the digest of an output, as a statement holds it.
func OutputDigest(members Members) (Members, error) { return run("outputDigest", members, false) }

// ContextRoot is the one digest over the context chunks a model read.
func ContextRoot(members Members) (Members, error) { return run("contextRoot", members, false) }

// ObserveAttribution notes a file's text before the AI assistant edits it.
func ObserveAttribution(members Members) (Members, error) {
	return run("attributionObserve", members, true)
}

// RecordAttributionEdit signs an edit the AI assistant made.
func RecordAttributionEdit(members Members) (Members, error) {
	return run("attributionRecord", members, true)
}

// FinalizeAttribution makes the list of who wrote which lines, signed by the
// person ("humanMldsaSecretKey" and "humanMldsaPublicKey" make the second
// signature, "postQuantum": false leaves it out).
func FinalizeAttribution(members Members) (Members, error) {
	return run("attributionFinalize", members, true)
}

// VerifyAttributionManifest checks that list against the files. It needs
// "humanMldsaKey" and "aiMldsaKey" beside the Ed25519 keys, or
// "requirePostQuantum": false for a list made with 5.0.0 or older.
func VerifyAttributionManifest(members Members) (Members, error) {
	return run("attributionVerify", members, false)
}

// BlameAttribution says who wrote each line.
func BlameAttribution(members Members) (Members, error) {
	return run("attributionBlame", members, false)
}

// Covenant makes a covenant from a "preset" or from its "parts".
func Covenant(members Members) (Members, error) { return run("covenant", members, false) }

// CheckCovenantCompliance says whether a file's covenant allows an
// "operation". "result" is the finished answer of C2paStep, and "whenNone"
// answers for a file with no covenant.
func CheckCovenantCompliance(members Members) (Members, error) {
	return run("covenantCheck", members, true)
}

// BindMediaIdentity ties an identity to a file for a C2PA manifest.
//
// With "seedB64", the identity's credential carries two proofs by default,
// Ed25519 and ML-DSA: give the identity's ML-DSA key too, as
// "mldsaSecretKey" and "mldsaPublicKey" (standard base64 of the raw key
// bytes). "postQuantum": false signs with the Ed25519 key alone. For a key
// held elsewhere, give "publicKeyB64" with "postQuantum": false: that key
// signs the Ed25519 proof alone.
func BindMediaIdentity(members Members) (Members, error) { return run("identityBind", members, true) }

// MediaManifest is the C2PA manifest your C2PA library writes into the file.
func MediaManifest(members Members) (Members, error) { return run("manifest", members, true) }

// CheckSignedMedia says whether a file that was just signed reads back as
// signed.
func CheckSignedMedia(members Members) (Members, error) { return run("selfCheck", members, false) }

// C2paStep is one step of checking a signed file, from your C2PA library's
// report.
//
// The identity's credential must carry a post-quantum proof by default:
// "requirePostQuantum": false accepts an Ed25519-only one. "mldsaKeys" pins
// ML-DSA keys by DID ({DID: "u..." Multikey}), since a did:key names only
// its Ed25519 key. A pinned ML-DSA key always requires its proof.
func C2paStep(members Members) (Members, error) { return run("c2paStep", members, true) }

// ManifestStore gives the C2PA store in the bytes of a PNG, JPEG, WAV or WebP
// file.
func ManifestStore(data []byte, mime string) (Members, error) {
	return runBytes(Members{"fn": "manifestStore", "mime": mime}, data)
}

// EmbedWatermark puts a mark people do not hear into 16-bit mono sound
// ("sampleRate", "did"). sound is left as it was; the marked copy comes back.
func EmbedWatermark(sound []byte, members Members) (Members, []byte, error) {
	marked := append([]byte(nil), sound...)
	answer, err := runBytes(rulesreq.Request("watermarkEmbed", members, true, nil), marked)
	if err != nil {
		return nil, nil, err
	}
	return answer, marked, nil
}

// DetectWatermark says whether a sound holds a mark ("sampleRate"). A mark
// never names a signer.
func DetectWatermark(sound []byte, members Members) (Members, error) {
	return runBytes(rulesreq.Request("watermarkDetect", members, false, nil), append([]byte(nil), sound...))
}
