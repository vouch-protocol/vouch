package core

/*
#include <stdlib.h>
#include "vouch_core.h"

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
