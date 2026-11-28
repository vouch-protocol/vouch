package pyjson

import (
	"strings"
	"testing"
)

var request = Options{MaxDepth: 64, SafeNumbers: true}

// j writes the JSON escape backslash-u for each "~u" in a test text.
func j(text string) string { return strings.ReplaceAll(text, "~u", "\\u") }

func TestFirstProblemInDocumentOrderWins(t *testing.T) {
	for text, want := range map[string]Problem{
		`{"a":1}`: None,
		`{}`:      None,
		"\n{}\n":  None,
		// Not JSON.
		``: NotJSON, `   `: NotJSON, `garbage`: NotJSON, `{"a":`: NotJSON, `{"a":}`: NotJSON,
		`{"a":1} x`: NotJSON, `{"a":1}{"b":2}`: NotJSON, `{} {}`: NotJSON, `[1,2`: NotJSON,
		`{"a":NaN}`: NotJSON, `{"a":Infinity}`: NotJSON, `{"a":-Infinity}`: NotJSON, `NaN`: NotJSON,
		`{"a":+1}`: NotJSON, `{"a":01}`: NotJSON, `{"a":0x10}`: NotJSON, `{"a":1.}`: NotJSON,
		`{"a":1e}`: NotJSON, `{"a":.5}`: NotJSON, `{"a":-}`: NotJSON, `{"a":1,}`: NotJSON,
		`[1,]`: NotJSON, `{"a" 1}`: NotJSON, `{a:1}`: NotJSON, `{"a":"x` + "\t" + `y"}`: NotJSON,
		`{"a":"\x"}`: NotJSON, `{"a":"~u12"}`: NotJSON, `{"a":"~ud800~uZZZZ"}`: NotJSON,
		"\xef\xbb\xbf{}": NotJSON, `{"a":nul}`: NotJSON, `{"a":True}`: NotJSON,
		"{\"a\":1}\x00": NotJSON, "\v{}": NotJSON, `{"a":1e+}`: NotJSON, `{"a":-01}`: NotJSON,
		// Numbers are checked as they are read, before what follows them.
		`{"a":1e400`:                  NumberOutOfRange,
		`[1e400]`:                     NumberOutOfRange,
		`{"a":9007199254740992.}`:     NumberOutOfRange,
		`{"a":12345678901234567e}`:    NumberOutOfRange,
		`{"a":9007199254740991.5}`:    NumberOutOfRange,
		`{"a":9007199254740991.4}`:    None,
		`{"a":9007199254740991}`:      None,
		`{"a":-9007199254740991}`:     None,
		`{"a":9007199254740992}`:      NumberOutOfRange,
		`{"a":-9.007199254740992e15}`: NumberOutOfRange,
		`{"a":1e-400,"b":-0,"c":0.0}`: None,
		`{"a":NaN,"b":1e400}`:         NotJSON,
		`{"a":1e400,"b":NaN}`:         NumberOutOfRange,
		// Repeats are found when their object closes.
		`{"a":1,"a":2}`:                   Repeat,
		`[{"a":1,"a":2}]`:                 Repeat,
		`{"a":{"b":1,"b":2},"c":1e400}`:   Repeat,
		`{"c":1e400,"a":{"b":1,"b":2}}`:   NumberOutOfRange,
		`{"a":1,"a":2,"b":1e400}`:         NumberOutOfRange,
		`{"a":1,"a":2`:                    NotJSON,
		`{"a":1,"a":2} x`:                 Repeat,
		`{"a":1,"~u0061":2}`:              Repeat,
		`{"~ud800":1,"~ud801":2}`:         NotUnicode,
		`{"~ufffd":1,"~ud800":2}`:         NotUnicode,
		`{"~ud800":1,"~ud800":2}`:         Repeat,
		`{"😀":1,"~ud83d~ude00":2}`:        Repeat,
		`{"a":[{"x":1},{"x":2}]}`:         None,
		`{"k":["a","a"],"a":1}`:           None,
		`{"a":{"c":[1,{"d":2}]},"a":3}`:   Repeat,
		`{"a":{"c":[1,{"d":2}]},"b":3}`:   None,
		`{"a":"b","b":"a"}`:               None,
		`{"intent":{},"intent":{}}`:       Repeat,
		`{"a":{"b":1},"a":{"b":1,"b":1}}`: Repeat,
		// Then the shape, then Unicode.
		`[]`: NotObject, `"x"`: NotObject, `1`: NotObject, `null`: NotObject, `["~ud800"]`: NotUnicode,
		`{"a":"~ud800"}`: NotUnicode, `{"a":"~udc00"}`: NotUnicode, `{"~udc00":"x"}`: NotUnicode,
		`{"a":"~ud800~ud800~udc00"}`: NotUnicode, `{"a":"~ud83d~ude00"}`: None, `{"a":"\\ud800"}`: None,
		`{"a":"~ud800x"}`: NotUnicode,
		// Bytes that are not UTF-8.
		"{\"a\":\"\xff\"}": NotUTF8, "{\"a\":\"\xed\xa0\x80\"}": NotUTF8, "{\"a\":\"\xc0\xaf\"}": NotUTF8,
	} {
		if got := Check([]byte(j(text)), request); got != want {
			t.Errorf("%q: %v, want %v", j(text), got, want)
		}
	}
}

func TestDepthIsCheckedFirst(t *testing.T) {
	nest := func(n int, inner string) string {
		return strings.Repeat("[", n) + inner + strings.Repeat("]", n)
	}
	for text, want := range map[string]Problem{
		`{"a":` + nest(63, "1") + `}`:                None, // 64 levels
		`{"a":` + nest(64, "1") + `}`:                TooDeep,
		strings.Repeat("[", 65):                      TooDeep, // unclosed, still too deep
		`{"a":` + nest(70, `"~ud800"`) + `}`:         TooDeep,
		`{"a":"~ud800","x":` + nest(70, "") + `}`:    TooDeep,
		"\xff" + nest(65, ""):                        TooDeep,
		`{"a":"` + strings.Repeat("[", 100) + `"}`:   None, // brackets in a string do not count
		`{"a":"\"` + strings.Repeat("[", 100) + `"}`: None,
		`{"a":1e400,"b":` + nest(70, "") + `}`:       TooDeep,
	} {
		if got := Check([]byte(j(text)), request); got != want {
			t.Errorf("%.60q: %v, want %v", j(text), got, want)
		}
	}
	if Depth([]byte(`{"a":[[]],"b":{}}`)) != 3 {
		t.Fatal("depth")
	}
}

func TestFileRules(t *testing.T) {
	file := Options{MaxDepth: 64}
	long := strings.Repeat("7", MaxIntDigits)
	for text, want := range map[string]Problem{
		`{"a":1e400}`:                     None, // Python reads inf
		`{"a":9007199254740993}`:          None,
		`{"a":` + long + `}`:              None,
		`{"a":-` + long + `}`:             None,
		`{"a":` + long + `7}`:             NumberTooLong,
		`{"a":-` + long + `7}`:            NumberTooLong,
		`{"a":` + long + `7.0}`:           None, // a float, not a whole number
		`{"a":` + long + `7,"a":1}`:       NumberTooLong,
		`{"a":1,"a":2,"b":` + long + `7}`: NumberTooLong,
		`{"a":NaN}`:                       NotJSON,
	} {
		if got := Check([]byte(text), file); got != want {
			t.Errorf("%.60q: %v, want %v", text, got, want)
		}
	}
	if got := Check([]byte(j(`["~ud800"]`)), Options{MaxDepth: 64, ShapeBeforeUnicode: true}); got != NotObject {
		t.Fatalf("files look at the shape first: %v", got)
	}
	lenient := Options{MaxDepth: 64, AllowRepeats: true}
	if got := Check([]byte(`{"a":1,"a":2}`), lenient); got != None {
		t.Fatalf("repeats allowed: %v", got)
	}
}

func TestHasLoneSurrogate(t *testing.T) {
	for text, want := range map[string]bool{
		`"😀"`: false, `"~ud800"`: true, `"~udc00"`: true, `"~ud800x"`: true,
		`"\\ud800"`: false, `"plain"`: false, `"~ud800A"`: true, `"é"`: false,
		`"~ud83d~ude00"`: false, `"~ud800~ud800~udc00"`: true, `"~ud800~u0041"`: true,
	} {
		if got := HasLoneSurrogate([]byte(j(text))); got != want {
			t.Fatalf("%s: %v, want %v", j(text), got, want)
		}
	}
}

func TestDeepTextDoesNotExhaustTheStack(t *testing.T) {
	deep := strings.Repeat("[", 1<<20) + strings.Repeat("]", 1<<20)
	if got := Check([]byte(deep), Options{}); got != NotObject {
		t.Fatalf("%v", got)
	}
}
