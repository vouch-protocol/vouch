package signer

import (
	"encoding/json"
	"reflect"
	"strings"
	"time"
)

// How the pacing wrappers call a rule of the Rust core. An answer in a shape
// the rule does not give is a refusal.

// pacedRequest writes an options struct as the members of a rule's request.
// A field's json tag names its member. With omitempty the member is left out
// when the field is nil, empty text or the zero time. A now member is the
// time now when zero, and a key member holds public keys.
func pacedRequest(options any) map[string]any {
	request := map[string]any{}
	fields := reflect.ValueOf(options)
	for i := range fields.NumField() {
		field, value := fields.Type().Field(i), fields.Field(i)
		name, flags, _ := strings.Cut(field.Tag.Get("json"), ",")
		omit := strings.Contains(flags, "omitempty")
		var member any
		if at, ok := value.Interface().(time.Time); ok {
			switch {
			case strings.Contains(flags, "now"):
				member = nowOr(at)
			case !at.IsZero():
				member = formatProtocolTime(at)
			case omit:
				continue
			}
		} else {
			switch value.Kind() {
			case reflect.Slice:
				if value.IsNil() {
					if omit {
						continue
					}
					value = reflect.MakeSlice(value.Type(), 0, 0)
				}
			case reflect.Map, reflect.Pointer, reflect.Interface:
				if value.IsNil() && omit {
					continue
				}
			case reflect.String:
				if value.Len() == 0 && omit {
					continue
				}
			}
			member = value.Interface()
		}
		if field.Tag.Get("key") != "" {
			member = keyMembers(member)
		}
		request[name] = member
	}
	return request
}

// keyMembers writes a key, or a map or list of keys, as the core reads them.
func keyMembers(keys any) any {
	switch held := keys.(type) {
	case map[string]any:
		return holderKeys(held)
	case []any:
		if held == nil {
			return held
		}
		out := make([]any, len(held))
		for i, key := range held {
			out[i] = budgetKey(key)
		}
		return out
	}
	return budgetKey(keys)
}

// pacedCall runs pacing.<name> and gives the members of its answer.
func pacedCall(name string, request map[string]any) (map[string]json.RawMessage, error) {
	request["fn"] = "pacing." + name
	var answer map[string]json.RawMessage
	err := limitsCall(request, &answer)
	return answer, err
}

// pacedMember reads one member of an answer. A member that is not there, or is
// null when it may not be, is a refusal.
func pacedMember(answer map[string]json.RawMessage, member string, mayBeNull bool, out any) error {
	raw, ok := answer[member]
	if !ok || (!mayBeNull && string(raw) == "null") {
		return &LimitRefusedError{}
	}
	return decodeExact(raw, out)
}

func pacedOne[T any](name string, request map[string]any, member string, mayBeNull bool) (T, error) {
	var out, none T
	answer, err := pacedCall(name, request)
	if err == nil {
		err = pacedMember(answer, member, mayBeNull, &out)
	}
	if err != nil {
		return none, err
	}
	return out, nil
}

// pacedAsk runs pacing.<name> and gives one member of its answer.
func pacedAsk[T any](name string, request map[string]any, member string) (T, error) {
	return pacedOne[T](name, request, member, false)
}

// pacedAskOrNil is pacedAsk for a member the rule may answer with null.
func pacedAskOrNil[T any](name string, request map[string]any, member string) (T, error) {
	return pacedOne[T](name, request, member, true)
}

// pacedObject runs pacing.<name> and gives the named members of its answer. A
// name ending in ? may be null.
func pacedObject(name string, request map[string]any, members ...string) (map[string]any, error) {
	answer, err := pacedCall(name, request)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(members))
	for _, member := range members {
		member, mayBeNull := strings.CutSuffix(member, "?")
		var value any
		if err := pacedMember(answer, member, mayBeNull, &value); err != nil {
			return nil, err
		}
		out[member] = value
	}
	return out, nil
}

// pacedSignedAnswer runs a rule that makes unsigned credentials, and signs the
// one in credential with signer, whose DID fills issuerMember. A dated rule
// takes validFrom, which is now unless given. A null credential (a refusal
// with a reason) stays null.
func pacedSignedAnswer(signer *Signer, name, issuerMember string, dated bool, request map[string]any, credential string, members ...string) (map[string]any, error) {
	now := time.Now()
	request[issuerMember] = signer.DID()
	if _, given := request["validFrom"]; dated && !given {
		request["validFrom"] = formatProtocolTime(now)
	}
	answer, err := pacedObject(name, request, members...)
	if err != nil || answer[credential] == nil {
		return answer, err
	}
	record, ok := answer[credential].(map[string]any)
	if !ok {
		return nil, &LimitRefusedError{}
	}
	if err := signer.signRecord(record, "", now); err != nil {
		return nil, err
	}
	return answer, nil
}

// pacedSigned is pacedSignedAnswer for a rule whose answer is the credential
// alone.
func pacedSigned(signer *Signer, name, issuerMember string, dated bool, request map[string]any) (map[string]any, error) {
	answer, err := pacedSignedAnswer(signer, name, issuerMember, dated, request, "credential", "credential")
	if err != nil {
		return nil, err
	}
	record, _ := answer["credential"].(map[string]any)
	return record, nil
}
