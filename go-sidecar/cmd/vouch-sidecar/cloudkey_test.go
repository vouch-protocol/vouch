package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// fakeAWS answers like the AWS KMS client, holding a local Ed25519 key.
type fakeAWS struct {
	private ed25519.PrivateKey
	spec    awstypes.KeySpec
	tamper  bool
	fail    bool
	signed  []*awskms.SignInput
}

func newFakeAWS(t *testing.T) *fakeAWS {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeAWS{private: private, spec: awstypes.KeySpecEccNistEdwards25519}
}

func (f *fakeAWS) GetPublicKey(_ context.Context, in *awskms.GetPublicKeyInput, _ ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error) {
	var public any = f.private.Public()
	algorithms := []awstypes.SigningAlgorithmSpec{awstypes.SigningAlgorithmSpecEd25519Sha512}
	if f.spec != awstypes.KeySpecEccNistEdwards25519 {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		public = &key.PublicKey
		algorithms = []awstypes.SigningAlgorithmSpec{awstypes.SigningAlgorithmSpecEcdsaSha256}
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, err
	}
	// The service answers with the key's full ARN, whatever name was asked for.
	return &awskms.GetPublicKeyOutput{KeyId: aws.String(testKeyARN), KeySpec: f.spec, SigningAlgorithms: algorithms, PublicKey: der}, nil
}

func (f *fakeAWS) Sign(_ context.Context, in *awskms.SignInput, _ ...func(*awskms.Options)) (*awskms.SignOutput, error) {
	f.signed = append(f.signed, in)
	if f.fail {
		return nil, errors.New("service unavailable")
	}
	if in.MessageType != awstypes.MessageTypeRaw || in.SigningAlgorithm != awstypes.SigningAlgorithmSpecEd25519Sha512 {
		return nil, errors.New("wrong signing settings")
	}
	signature := ed25519.Sign(f.private, in.Message)
	if f.tamper {
		signature[0] ^= 1
	}
	return &awskms.SignOutput{Signature: signature}, nil
}

// fakeGCP answers like the Google Cloud KMS client.
type fakeGCP struct {
	private   ed25519.PrivateKey
	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	requests  []*kmspb.AsymmetricSignRequest
}

func (f *fakeGCP) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	der, _ := x509.MarshalPKIXPublicKey(f.private.Public())
	return &kmspb.PublicKey{
		Name:      req.Name,
		Algorithm: f.algorithm,
		Pem:       string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

func (f *fakeGCP) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	f.requests = append(f.requests, req)
	if req.Digest != nil || len(req.Data) == 0 {
		return nil, errors.New("Ed25519 signs the raw data, never a digest")
	}
	return &kmspb.AsymmetricSignResponse{Signature: ed25519.Sign(f.private, req.Data)}, nil
}

const testKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

const gcpKeyName = "projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1"

func signThrough(t *testing.T, s *signer.Signer) map[string]any {
	t.Helper()
	rec := do(t, localHandler(t, s, serverConfig{postQuantum: pqNone, keySource: keyFromCloud}), http.MethodPost, "/sign", goodIntent)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var credential map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &credential); err != nil {
		t.Fatal(err)
	}
	return credential
}

func TestAWSCloudKeySignsCredentialsThatVerify(t *testing.T) {
	fake := newFakeAWS(t)
	s, did, err := cloudSigner(&awsKey{client: fake, keyID: "alias/agent"}, testDID, 300)
	if err != nil || did != testDID {
		t.Fatalf("%s %v", did, err)
	}
	credential := signThrough(t, s)
	ok, err := signer.VerifyDataIntegrityProof(credential, fake.private.Public().(ed25519.PublicKey))
	if !ok || err != nil {
		t.Fatalf("a cloud-signed credential must verify with the cloud key: %v", err)
	}
	// Signing names the key's ARN, so moving the alias later cannot swap keys.
	if len(fake.signed) != 1 || *fake.signed[0].KeyId != testKeyARN {
		t.Fatalf("sign calls: %d", len(fake.signed))
	}
}

func TestGCPCloudKeySignsTheRawData(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	fake := &fakeGCP{private: private, algorithm: kmspb.CryptoKeyVersion_EC_SIGN_ED25519}
	s, _, err := cloudSigner(gcpKey{client: fake, name: gcpKeyName}, testDID, 300)
	if err != nil {
		t.Fatal(err)
	}
	credential := signThrough(t, s)
	if ok, err := signer.VerifyDataIntegrityProof(credential, private.Public().(ed25519.PublicKey)); !ok || err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(fake.requests) != 1 || fake.requests[0].Name != gcpKeyName {
		t.Fatal("expected one sign request for the key version")
	}
}

func TestCloudKeyThatIsNotEd25519IsRefused(t *testing.T) {
	fake := newFakeAWS(t)
	fake.spec = awstypes.KeySpecEccNistP256
	if _, _, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, testDID, 300); err == nil || !strings.Contains(err.Error(), "ECC_NIST_EDWARDS25519") {
		t.Fatalf("a P-256 key must be refused: %v", err)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	gcp := &fakeGCP{private: private, algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}
	if _, _, err := cloudSigner(gcpKey{client: gcp, name: gcpKeyName}, testDID, 300); err == nil || !strings.Contains(err.Error(), "EC_SIGN_ED25519") {
		t.Fatalf("a P-256 Google key must be refused: %v", err)
	}
}

// A signature the cloud key's public half does not verify, or a failed call,
// is never turned into a credential.
func TestBadOrMissingCloudSignatureGivesNoCredential(t *testing.T) {
	for name, edit := range map[string]func(*fakeAWS){
		"altered signature": func(f *fakeAWS) { f.tamper = true },
		"service failure":   func(f *fakeAWS) { f.fail = true },
	} {
		fake := newFakeAWS(t)
		edit(fake)
		s, _, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, testDID, 300)
		if err != nil {
			t.Fatal(err)
		}
		rec := do(t, localHandler(t, s, serverConfig{postQuantum: pqNone}), http.MethodPost, "/sign", goodIntent)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "proofValue") {
			t.Fatalf("%s: status %d: %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestCloudKeyWithoutDIDSignsAsDIDKey(t *testing.T) {
	fake := newFakeAWS(t)
	s, did, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, "", 300)
	want, _ := signer.DIDKeyFromEd25519(fake.private.Public().(ed25519.PublicKey))
	if err != nil || did != want {
		t.Fatalf("did %s, want %s (%v)", did, want, err)
	}
	// The credential verifies under the key its did:key names.
	credential := signThrough(t, s)
	if ok, err := signer.VerifyDataIntegrityProof(credential, fake.private.Public().(ed25519.PublicKey)); !ok || err != nil {
		t.Fatalf("a did:key credential must verify with the cloud key: %v", err)
	}
}

func TestCloudFailureGivesAFixedAnswer(t *testing.T) {
	fake := newFakeAWS(t)
	fake.fail = true
	s, _, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, testDID, 300)
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, localHandler(t, s, serverConfig{postQuantum: pqNone}), http.MethodPost, "/sign", goodIntent)
	if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != cloudDidNotSign {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestCloudKeySettingsThatCannotWorkAreRefused(t *testing.T) {
	for _, c := range []struct {
		key, seed      string
		dev, hyb, sens bool
		wantInText     string
	}{
		{key: "agent.jwk", wantInText: "--key"},
		{seed: "00", wantInText: seedEnv},
		{dev: true, wantInText: "--dev"},
		{hyb: true, wantInText: "post-quantum"},
		{sens: true, wantInText: "--sensitive"},
	} {
		if err := cloudKeyConflicts(c.key, c.seed, c.dev, c.hyb, c.sens); err == nil || !strings.Contains(err.Error(), c.wantInText) {
			t.Fatalf("expected a refusal naming %s: %v", c.wantInText, err)
		}
	}
	for spec, want := range map[string]string{
		"azure:https://v.vault.azure.net/keys/k": "Ed25519",
		"vault:k":                                "unknown service",
		"aws":                                    "aws:<key id>",
		"gcp:projects/p/locations/l/keyRings/r/cryptoKeys/k": "cryptoKeyVersions",
	} {
		if _, err := cloudKeyFor(context.Background(), spec); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: expected %q: %v", spec, want, err)
		}
	}
}

// Every read-only endpoint answers for a cloud signer, with no post-quantum key.
func TestCloudSignerServesItsPublicEndpoints(t *testing.T) {
	fake := newFakeAWS(t)
	s, did, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, "", 300)
	if err != nil {
		t.Fatal(err)
	}
	h := newHandler(s, serverConfig{did: did, postQuantum: pqNone, keySource: keyFromCloud, loopbackOnly: true})
	for _, path := range []string{"/pubkey", "/.well-known/did.json", "/did", "/health"} {
		rec := do(t, h, http.MethodGet, path, "")
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "mldsa44") || strings.Contains(rec.Body.String(), "#key-2") {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	rec := do(t, h, http.MethodPost, "/sign/hybrid", goodIntent)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "cloud key") {
		t.Fatalf("/sign/hybrid: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/sign", `{"payload":{"action":"read"}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cloud key signs intents only") {
		t.Fatalf("payload form: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDIDKeyOfAnotherKeyIsRefused(t *testing.T) {
	fake := newFakeAWS(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherDID, _ := signer.DIDKeyFromEd25519(other)
	if _, _, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, otherDID, 300); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("a did:key of another key must be refused: %v", err)
	}
	own, _ := signer.DIDKeyFromEd25519(fake.private.Public().(ed25519.PublicKey))
	if _, did, err := cloudSigner(&awsKey{client: fake, keyID: "k"}, own, 300); err != nil || did != own {
		t.Fatalf("its own did:key must be accepted: %v", err)
	}
}

func TestRegionComesFromAKeyARN(t *testing.T) {
	for key, want := range map[string]string{
		testKeyARN:            "eu-west-1",
		"alias/agent":         "",
		"1234abcd-12ab-34cd":  "",
		"arn:aws:s3:::bucket": "",
	} {
		if got := arnRegion(key); got != want {
			t.Fatalf("%s: %q, want %q", key, got, want)
		}
	}
}
