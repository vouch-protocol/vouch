package core

/*
#include <stdlib.h>
// A clear error when the Rust core has not been built yet (lib/ is empty).
#if defined(__has_include)
#if !__has_include("vouch_core.h")
#error "go-sidecar/lib/vouch_core.h is missing. Build the Rust core first: run bash build-native.sh in go-sidecar (it needs Rust from https://rustup.rs), then go build again."
#else
#include "vouch_core.h"
#endif
#else
#include "vouch_core.h"
#endif

typedef char *(*vouch_fn1)(const char *, char **);
*/
import "C"

// CreateDidWebvhLog makes a new did:webvh DID and the first entry of its log
// (vouch_create_did_webvh_log): {"seed", "domain", "path", "now"} to
// {"did", "log", "url"} or {"error": {"code", "text"}}. The seed goes in as
// a secret: the request text is wiped after the call, and the core wipes its
// own copy.
func CreateDidWebvhLog(request map[string]any, seed []byte) ([]byte, error) {
	return callSecret(C.vouch_fn1(C.vouch_create_did_webvh_log), request,
		map[string][]byte{"seed": seed})
}
