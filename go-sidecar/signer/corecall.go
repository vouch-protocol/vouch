package signer

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// checkUTF8 refuses a value that holds a string that is not UTF-8 (JSON
// would carry it as U+FFFD, so the core would see a different value).
func checkUTF8(value any) error {
	switch v := value.(type) {
	case string:
		if !utf8.ValidString(v) {
			return errors.New("a string is not UTF-8")
		}
	case map[string]any:
		for k, item := range v {
			if !utf8.ValidString(k) {
				return errors.New("a string is not UTF-8")
			}
			if err := checkUTF8(item); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := checkUTF8(item); err != nil {
				return err
			}
		}
	case []map[string]any:
		for _, item := range v {
			if err := checkUTF8(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// coreError turns a core refusal into a Go error with the reference's text
// (the core prefixes its own error kind, "json error: ").
func coreError(err error) error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return errors.New(coreText(ce.Msg))
	}
	return err
}

// coreText strips the core's error-kind prefix from a message.
func coreText(msg string) string {
	return strings.TrimPrefix(msg, "json error: ")
}

// formatProtocolTime writes t as a protocol time, keeping a fraction of a
// second when it has one (the core reads it at microsecond precision).
func formatProtocolTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.999999999Z")
}

// strictIssuerOf returns the issuer DID of a credential whose issuer is a
// string (or the first entry of a list), else "".
func strictIssuerOf(credential map[string]any) string {
	switch v := credential["issuer"].(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			s, _ := v[0].(string)
			return s
		}
	}
	return ""
}
