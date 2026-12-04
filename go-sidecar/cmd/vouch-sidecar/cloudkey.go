package main

// Signing with an Ed25519 key held by a cloud key service (--kms, or
// VOUCH_KEY=kms:aws:... / kms:gcp:...).
//
// The key never leaves the service: the sidecar sends the 64-byte Data
// Integrity signing input, the service signs it with pure Ed25519, and the
// sidecar checks the signature against the key's public half before it uses
// it. The same rules as the reference, vouch/kms.py:
//
//	aws:<key id, ARN or alias>  key spec ECC_NIST_EDWARDS25519, ED25519_SHA_512 over the RAW message
//	gcp:<key version name>      algorithm EC_SIGN_ED25519, signed over the raw data
//
// Azure Key Vault has no Ed25519 keys, so it cannot sign these credentials.

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	gcpkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/aws/aws-sdk-go-v2/config"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/googleapis/gax-go/v2"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	keyFromCloud = "cloud key"
	// cloudTimeout bounds one call to the key service.
	cloudTimeout = 10 * time.Second
)

const azureHasNoEd25519 = "Azure Key Vault and Azure Managed HSM do not offer Ed25519 keys, and " +
	"Vouch Protocol credentials are signed with Ed25519. Use AWS KMS or Google Cloud KMS, or keep " +
	"the key in a passphrase-locked identity file made by `vouch init`"

// cloudKey is a signing key in a cloud key service.
type cloudKey interface {
	publicKey(ctx context.Context) (ed25519.PublicKey, error)
	sign(ctx context.Context, message []byte) ([]byte, error)
}

// awsKMS is the part of the AWS KMS client the sidecar uses.
type awsKMS interface {
	GetPublicKey(ctx context.Context, in *awskms.GetPublicKeyInput, opts ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *awskms.SignInput, opts ...func(*awskms.Options)) (*awskms.SignOutput, error)
}

type awsKey struct {
	client awsKMS
	keyID  string
	// arn is the key's full ARN, learned from GetPublicKey. Signing names the
	// ARN, so an alias moved to another key later cannot change which key
	// signs under the public key this sidecar publishes.
	arn *string
}

func (k *awsKey) publicKey(ctx context.Context) (ed25519.PublicKey, error) {
	out, err := k.client.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: &k.keyID})
	if err != nil {
		return nil, err
	}
	if out.KeyId != nil && *out.KeyId != "" {
		k.arn = out.KeyId
	}
	if out.KeySpec != awstypes.KeySpecEccNistEdwards25519 ||
		!slices.Contains(out.SigningAlgorithms, awstypes.SigningAlgorithmSpecEd25519Sha512) {
		return nil, fmt.Errorf("AWS KMS key %s is not an Ed25519 signing key. Create one with key "+
			"spec ECC_NIST_EDWARDS25519 and key usage SIGN_VERIFY", k.keyID)
	}
	return ed25519FromDER(out.PublicKey)
}

func (k *awsKey) sign(ctx context.Context, message []byte) ([]byte, error) {
	keyID := &k.keyID
	if k.arn != nil {
		keyID = k.arn
	}
	out, err := k.client.Sign(ctx, &awskms.SignInput{
		KeyId:            keyID,
		Message:          message,
		MessageType:      awstypes.MessageTypeRaw,
		SigningAlgorithm: awstypes.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

// gcpKMS is the part of the Google Cloud KMS client the sidecar uses.
type gcpKMS interface {
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...gax.CallOption) (*kmspb.PublicKey, error)
	AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
}

type gcpKey struct {
	client gcpKMS
	name   string
}

func (k gcpKey) publicKey(ctx context.Context) (ed25519.PublicKey, error) {
	out, err := k.client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: k.name})
	if err != nil {
		return nil, err
	}
	if out.GetAlgorithm() != kmspb.CryptoKeyVersion_EC_SIGN_ED25519 {
		return nil, fmt.Errorf("Google Cloud KMS key %s is not an Ed25519 signing key. Create one "+
			"with algorithm EC_SIGN_ED25519", k.name)
	}
	block, _ := pem.Decode([]byte(out.GetPem()))
	if block == nil {
		return nil, errors.New("Google Cloud KMS returned a public key that is not PEM")
	}
	return ed25519FromDER(block.Bytes)
}

func (k gcpKey) sign(ctx context.Context, message []byte) ([]byte, error) {
	out, err := k.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{Name: k.name, Data: message})
	if err != nil {
		return nil, err
	}
	return out.GetSignature(), nil
}

// arnRegion returns the region of a key ARN (arn:aws:kms:<region>:...), or "".
func arnRegion(key string) string {
	parts := strings.Split(key, ":")
	if len(parts) >= 6 && parts[0] == "arn" && parts[2] == "kms" {
		return parts[3]
	}
	return ""
}

func ed25519FromDER(der []byte) (ed25519.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("the cloud key's public key cannot be read: %w", err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the cloud key is not an Ed25519 key")
	}
	return public, nil
}

// cloudKeyFor makes the cloud key a --kms value names, with the service's
// usual credentials (the AWS credential chain, or Google application default
// credentials).
func cloudKeyFor(ctx context.Context, spec string) (cloudKey, error) {
	service, key, _ := strings.Cut(spec, ":")
	if key == "" {
		return nil, errors.New("--kms needs aws:<key id> or gcp:<key version name>")
	}
	switch service {
	case "aws":
		var options []func(*config.LoadOptions) error
		// A key ARN names its own region; otherwise the usual AWS settings
		// (AWS_REGION, the shared config file) decide.
		if region := arnRegion(key); region != "" {
			options = append(options, config.WithRegion(region))
		}
		cfg, err := config.LoadDefaultConfig(ctx, options...)
		if err != nil {
			return nil, fmt.Errorf("AWS configuration: %w", err)
		}
		if cfg.Region == "" {
			return nil, errors.New("no AWS region is set: set AWS_REGION, or name the key by its full ARN")
		}
		return &awsKey{client: awskms.NewFromConfig(cfg), keyID: key}, nil
	case "gcp":
		if !strings.Contains(key, "/cryptoKeyVersions/") {
			return nil, errors.New("--kms gcp: needs the full name of a key version, ending in /cryptoKeyVersions/<n>")
		}
		client, err := gcpkms.NewKeyManagementClient(ctx)
		if err != nil {
			return nil, fmt.Errorf("Google Cloud KMS client: %w", err)
		}
		return gcpKey{client: client, name: key}, nil
	case "azure":
		return nil, errors.New(azureHasNoEd25519)
	default:
		return nil, fmt.Errorf("--kms names an unknown service %q: use aws: or gcp:", service)
	}
}

// cloudKeyConflicts refuses settings that cannot go with a cloud key. otherKey
// names another key setting given beside it ("--key", "VOUCH_KEY"), or "".
func cloudKeyConflicts(otherKey string, dev, hybrid, sensitive bool) error {
	var clashes []string
	if otherKey != "" {
		clashes = append(clashes, otherKey)
	}
	if dev {
		clashes = append(clashes, "--dev")
	}
	if len(clashes) > 0 {
		return fmt.Errorf("--kms signs with a cloud key, so leave out %s", strings.Join(clashes, " and "))
	}
	if hybrid {
		return errors.New("signing.hybrid needs the post-quantum key saved with an identity; a cloud key " +
			"signs Ed25519 proofs only. Sign with the saved identity, or set signing.hybrid to false")
	}
	if sensitive {
		return errors.New("-s/--sensitive signs the payload form, which needs the private key in " +
			"this process; a cloud key signs intents only. Leave out --kms or -s")
	}
	return nil
}

// cloudSigner builds a signer whose Ed25519 key stays in the cloud service.
// Without a DID it signs as a did:key of the cloud key.
func cloudSigner(key cloudKey, did string, defaultSeconds int) (*signer.Signer, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cloudTimeout)
	defer cancel()
	public, err := key.publicKey(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("cloud key: %w", err)
	}
	own, err := signer.DIDKeyFromEd25519(public)
	if err != nil {
		return nil, "", err
	}
	switch {
	case did == "":
		did = own
	case strings.HasPrefix(did, "did:key:") && did != own:
		return nil, "", fmt.Errorf("--did %s is the did:key of a different key; this cloud key's did:key is %s", did, own)
	}
	// The signer's callback has no request context, so each call is bounded by
	// cloudTimeout instead of by the HTTP request.
	sign := func(message []byte) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), cloudTimeout)
		defer cancel()
		signature, err := key.sign(ctx, message)
		if err != nil {
			slog.Error("the cloud key did not sign", "error", err.Error())
			return nil
		}
		// A signature the key's public half does not verify is never used.
		if len(signature) != ed25519.SignatureSize || !ed25519.Verify(public, message, signature) {
			slog.Error("the cloud key returned a signature that its public key does not verify")
			return nil
		}
		return signature
	}
	s, err := signer.NewBackend(did, public, sign, defaultSeconds)
	if err != nil {
		return nil, "", err
	}
	return s, did, nil
}
