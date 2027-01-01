package media_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/media"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/tools"
	"github.com/vouch-protocol/vouch/go-sidecar/transport"
)

// testSound is the sound the vectors name by its number of samples.
func testSound(samples int) []byte {
	out := make([]byte, samples*2)
	for i := range samples {
		binary.LittleEndian.PutUint16(out[i*2:], uint16(int16((i*7919)%20001-10000)))
	}
	return out
}

// oneSignature is request with the opt-out: the vectors hold records with one
// signature.
func oneSignature(request any) any {
	members, _ := request.(map[string]any)
	fn, _ := members["fn"].(string)
	switch fn {
	case "recordSign", "recordFinish", "provenanceSign", "attributionRecord", "attributionFinalize", "toolSign":
		members["postQuantum"] = false
	case "recordStep", "provenanceVerify", "replayCheck", "attributionVerify", "attributionBlame", "toolCheck":
		members["requirePostQuantum"] = false
	}
	return request
}

func TestSharedVectors(t *testing.T) {
	entries := map[string]func(any) ([]byte, error){
		"media": core.MediaRules, "transport": core.TransportRules, "tool": core.ToolRules,
	}
	count := 0
	for _, name := range []string{"media/mt-vec1", "transport/mt-vec2"} {
		raw, err := os.ReadFile("../../test-vectors/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var vector struct{ Cases []map[string]any }
		if err := json.Unmarshal(raw, &vector); err != nil {
			t.Fatal(err)
		}
		for _, c := range vector.Cases {
			count++
			var answer []byte
			var data []byte
			if c["rules"] == "bytes" {
				if text, ok := c["dataB64"].(string); ok {
					data, _ = base64.StdEncoding.DecodeString(text)
				} else {
					data = testSound(int(c["sound"].(float64)))
				}
				answer, err = core.MediaBytes(c["request"], data)
			} else {
				answer, err = entries[c["rules"].(string)](oneSignature(c["request"]))
			}
			if c["error"] == true {
				if err == nil {
					t.Errorf("%s: allowed", c["name"])
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", c["name"], err)
				continue
			}
			var got, want any = nil, c["expect"]
			if err := json.Unmarshal(answer, &got); err != nil {
				t.Fatal(err)
			}
			// The vectors are older than the member that names who was checked on
			// one signature.
			delete(got.(map[string]any), "oneSignature")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s", c["name"], answer)
			}
			if c["markFound"] == true {
				rate := c["request"].(map[string]any)["sampleRate"]
				found, err := media.DetectWatermark(data, media.Members{"sampleRate": rate})
				if err != nil || found["payloadHash"] != want.(map[string]any)["payloadHash"] {
					t.Errorf("%s: the mark is not there", c["name"])
				}
				// The very same samples on every platform.
				if digest, err := media.ComputeFileDigest(data); err != nil || digest != c["markedDigest"] {
					t.Errorf("%s: the marked sound is not the same: %s %v", c["name"], digest, err)
				}
			}
		}
	}
	if count != 100 {
		t.Errorf("%d cases", count)
	}
}

func agent(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	name, err := signer.EncodeEd25519Public(public)
	if err != nil {
		t.Fatal(err)
	}
	return private, "did:key:" + name
}

func TestRecordRefusesTamperAndAnotherKey(t *testing.T) {
	key, did := agent(t)
	_, other := agent(t)
	file := []byte("picture")
	signed, err := media.SignImageNative(file, key.Seed(), media.Members{"did": did, "displayName": "Ana", "postQuantum": false})
	if err != nil {
		t.Fatal(err)
	}
	record := signed["record"].(string)
	valid := func(data []byte, record string, members media.Members) any {
		if members == nil {
			members = media.Members{}
		}
		members["requirePostQuantum"] = false
		answer, err := media.VerifyImageNative(data, record, members, media.Host{})
		if err != nil {
			t.Fatal(err)
		}
		return answer["valid"]
	}
	if valid(file, record, nil) != true ||
		valid([]byte("picture!"), record, nil) != false ||
		valid(file, record, media.Members{"publicKey": other}) != false ||
		valid(file, strings.Replace(record, "Ana", "Eve", 1), nil) != false ||
		valid(file, "not a record", nil) != false {
		t.Error("record checks")
	}
	if _, err := media.SignImageNative(file, key.Seed(), media.Members{"did": other, "displayName": "Ana", "postQuantum": false}); err == nil {
		t.Error("signed for another key's DID")
	}
	sound := testSound(220_500)
	before := slices.Clone(sound)
	_, marked, err := media.EmbedWatermark(sound, media.Members{"sampleRate": 44100, "did": did})
	if err != nil {
		t.Fatal(err)
	}
	found, err := media.DetectWatermark(marked, media.Members{"sampleRate": 44100})
	if err != nil || found["valid"] != true || !slices.Equal(sound, before) {
		t.Error("watermark")
	}
}

type fixed struct{ name, to string }

func (f fixed) Name() string                                    { return f.name }
func (f fixed) CanRoute(context.Context, string) bool           { return true }
func (f fixed) Resolve(context.Context, string) (string, error) { return f.to, nil }
func (f fixed) Send(_ context.Context, _, to string) (any, error) {
	if to == "down" {
		return nil, errors.New("it is down")
	}
	return nil, nil
}

func TestTransportAndTools(t *testing.T) {
	built, err := transport.BuildEnvelope(transport.Members{
		"from": "did:web:a.example", "to": "did:web:b.example",
		"payload": `{"issuer":"did:web:a.example"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire := built["wire"].(string)
	manager, _ := transport.NewTransportManager(fixed{"udna", ""}, fixed{"relay", "down"}, fixed{"http", "here"})
	delivered, err := manager.Dispatch(context.Background(), wire)
	if err != nil || delivered.Transport != "http" || !slices.Equal(delivered.Attempts, []string{"udna", "relay", "http"}) {
		t.Fatal(delivered, err)
	}
	altered := strings.Replace(wire, `did:web:a.example"}`, `did:web:evil.example"}`, 1)
	if _, err := manager.Dispatch(context.Background(), altered); !errors.Is(err, transport.ErrPayloadIntegrity) {
		t.Error("altered envelope:", err)
	}
	down, _ := transport.NewTransportManager(fixed{"relay", "down"})
	_, err = down.Dispatch(context.Background(), wire)
	if err == nil || err.Error() != "no transport could deliver to did:web:b.example (tried: relay): relay: it is down" {
		t.Error(err)
	}
	if _, err := transport.NewTransportManager(); err == nil {
		t.Error("no transports")
	}

	key, did := agent(t)
	seed := base64.StdEncoding.EncodeToString(key.Seed())
	route, err := transport.BuildRouteRecord(transport.Members{"seedB64": seed, "did": did, "endpoint": "https://a.example/inbox"})
	if err != nil {
		t.Fatal(err)
	}
	record := route["record"].(string)
	good, _ := transport.VerifyRouteRecord(transport.Members{"record": record})
	moved, _ := transport.VerifyRouteRecord(transport.Members{"record": strings.Replace(record, "a.example", "evil.example", 1)})
	replay, _ := transport.AcceptRouteRecord(transport.Members{"record": record, "did": did, "highestSeq": int64(route["seq"].(float64)) + 1})
	if good["valid"] != true || moved["valid"] != false || replay["refused"] == nil {
		t.Error("route", good, moved, replay)
	}
	tool := `{"name":"read","description":"Reads."}`
	signed, err := tools.SignTool(tools.Members{"seedB64": seed, "did": did, "tool": tool, "postQuantum": false})
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(text string) any {
		answer, err := tools.CheckTool(tools.Members{"tool": text, "publishers": map[string]any{did: did}, "requirePostQuantum": false})
		if err != nil {
			t.Fatal(err)
		}
		return answer["allowed"]
	}
	text := signed["tool"].(string)
	if allowed(text) != true || allowed(strings.Replace(text, "Reads.", "Sends.", 1)) != false || allowed(tool) != false {
		t.Error("tool checks")
	}
}
