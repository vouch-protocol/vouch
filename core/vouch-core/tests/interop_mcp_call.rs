//! What to sign for a call to an MCP tool or to a plain function: the rules
//! `readListing`, `toolCall` and `functionCall` of the identity entry point.
//!
//! The cases follow `tests/test_agent_call_refusals.py`. A call is signed for
//! exactly what the server publishes, and refused when the server says
//! nothing, says something unclear, or the call does not fit it. The target is
//! the caller's or the grant's, never the server's.
//!
//! With `VOUCH_MCP_CALL_CASES` set to one or more files (joined with `:`), the
//! last test also runs every case in them: random calls with the answers of
//! the Python reference. Each file is `{"toolCalls": [{"name", "calls":
//! [{"pages", "tool", "arguments", "target", "parentCredential", "expect"}]}],
//! "functionCalls": [{"request", "expect"}]}`, where `expect` is
//! `{"refusal": text}`, `{"error": text}` or `{"intent": {...}, "arguments"?:
//! {...}}`.
#![cfg(feature = "std")]

use std::collections::BTreeMap;

use serde_json::{json, Value};

use vouch_core::identity::rules_json;
use vouch_core::jcs::canonicalize_to_string;

const TARGET: &str = "crm";
const INTENT: &str = "com.vouch-protocol/intent";

fn ask(request: Value) -> Result<Value, String> {
    rules_json(&request).map_err(|e| e.to_string())
}

/// A listed tool, as a server writes it.
fn tool(name: &str, said: Value, properties: &[&str]) -> Value {
    let mut schema = json!({"type": "object", "properties": {}});
    for p in properties {
        schema["properties"][*p] = json!({"type": "string"});
    }
    let mut out = json!({"name": name, "inputSchema": schema});
    if !said.is_null() {
        out["_meta"] = json!({ INTENT: said });
    }
    out
}

/// One session with a server: what it lists, page by page, and what the host
/// keeps.
struct Session {
    pages: Vec<Value>,
    seen: Value,
    listed: usize,
}

impl Session {
    fn new(pages: Vec<Value>) -> Self {
        Session {
            pages,
            seen: Value::Null,
            listed: 0,
        }
    }

    fn one(tools: Value) -> Self {
        Session::new(vec![tools])
    }

    /// One call, as a host makes it: toolCall, then the listing when it is
    /// asked for, then toolCall again.
    fn call(
        &mut self,
        tool: &str,
        arguments: Value,
        target: Value,
        parent: Value,
    ) -> Result<Value, String> {
        let request = |seen: &Value, listed: bool| {
            json!({
                "fn": "toolCall",
                "seen": seen,
                "tool": tool,
                "arguments": arguments,
                "target": target,
                "parentCredential": parent,
                "listed": listed,
            })
        };
        let first = ask(request(&self.seen, false))?;
        if first.get("list") != Some(&json!(true)) {
            return Ok(first);
        }
        assert_eq!(first, json!({"list": true}));
        self.listed += 1;
        let mut listing = Value::Null;
        for (i, page) in self.pages.iter().enumerate() {
            let answer = ask(json!({
                "fn": "readListing",
                "seen": self.seen,
                "listing": listing,
                "tools": page,
                "last": i + 1 == self.pages.len(),
                "tool": tool,
            }))?;
            if answer.get("refusal").is_some() {
                return Ok(answer);
            }
            match (answer.get("listing"), answer.get("seen")) {
                (Some(next), None) => listing = next.clone(),
                (None, Some(seen)) => self.seen = seen.clone(),
                _ => panic!("readListing gave {answer}"),
            }
        }
        ask(request(&self.seen, true))
    }

    fn crm(&mut self, tool: &str, arguments: Value) -> Result<Value, String> {
        self.call(tool, arguments, json!(TARGET), Value::Null)
    }
}

fn refusal(answer: &Result<Value, String>) -> String {
    match answer {
        Ok(answer) => match answer.get("refusal").and_then(Value::as_str) {
            Some(text) => text.to_string(),
            None => panic!("not refused: {answer}"),
        },
        Err(e) => panic!("an error, not a refusal: {e}"),
    }
}

fn signed(answer: &Result<Value, String>) -> Value {
    match answer {
        Ok(answer) if answer.get("sign").is_some() => answer["sign"].clone(),
        other => panic!("not signed: {other:?}"),
    }
}

#[test]
fn all_arguments_are_signed_exactly_as_they_are_sent() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"arguments": "all"}),
        &["id", "when", "tags"]
    )]));
    let args = json!({"id": 1, "tags": ["b", "a"], "when": 2.0});
    let answer = s.crm("read", args.clone());
    assert_eq!(answer.as_ref().unwrap()["arguments"], args);
    assert_eq!(
        signed(&answer),
        json!({
            "action": "read",
            "target": TARGET,
            "resource": canonicalize_to_string(&args),
            "validSeconds": 60,
        })
    );
    let rounds = &answer.unwrap()["rounds"];
    assert_eq!(rounds["most"], 3);
    assert_eq!(rounds["mostWithoutAnswers"], 1);
    assert!(rounds["tooMany"]
        .as_str()
        .unwrap()
        .starts_with("the next round of read was not sent"));
}

#[test]
fn a_template_is_filled_as_the_guard_fills_it() {
    let said = json!({"resource": "reports/{year}/{name}"});
    let mut s = Session::one(json!([tool("read", said, &["year", "name", "x"])]));
    let answer = s.crm(
        "read",
        json!({"year": 2026, "name": "q3.txt", "x": "unsigned"}),
    );
    assert_eq!(signed(&answer)["resource"], "reports/2026/q3.txt");
}

#[test]
fn the_amount_the_server_names_is_signed() {
    let said = json!({"resource": "pay/{to}", "amount": "cost"});
    let mut s = Session::one(json!([tool("pay", said, &["to", "cost"])]));
    assert_eq!(
        signed(&s.crm("pay", json!({"to": "acme", "cost": 5})))["amount"],
        5
    );
    // The tool's own default counts when the call leaves the amount out.
    let mut listed = tool(
        "pay",
        json!({"resource": "pay/{to}", "amount": "cost"}),
        &["to", "cost"],
    );
    listed["inputSchema"]["properties"]["cost"]["default"] = json!(2.5);
    let mut s = Session::one(json!([listed]));
    let answer = s.crm("pay", json!({"to": "acme"}));
    assert_eq!(signed(&answer)["amount"], 2.5);
    assert_eq!(answer.unwrap()["arguments"], json!({"to": "acme"}));
}

#[test]
fn a_tool_without_intent_is_refused() {
    let mut s = Session::one(json!([tool("read", Value::Null, &["id"])]));
    let said = refusal(&s.crm("read", json!({"id": 1})));
    assert!(said.starts_with("read was not sent: the server publishes nothing about what to sign"));
    assert!(!said.contains("call_tool") && !said.contains("yourself"));
    assert!(said.contains("its owner") && said.contains("update"));
}

#[test]
fn a_tool_the_server_does_not_list_is_refused() {
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    let said = refusal(&s.crm("write", json!({"id": 1})));
    assert_eq!(
        said,
        "write was not sent: the server lists no tool named 'write'"
    );
}

#[test]
fn an_unclear_intent_is_refused() {
    let long = format!("r/{}/{{id}}", "x".repeat(4096));
    let cases = [
        (json!([4]), "not a JSON object"),
        (json!("reports/{id}"), "not a JSON object"),
        (json!({"resource": "r/{id}", "scope": "all"}), "'scope'"),
        (json!({"version": 2, "arguments": "all"}), "version 2"),
        (json!({"version": "1", "arguments": "all"}), "version \"1\""),
        (json!({"version": true, "arguments": "all"}), "version true"),
        (json!({"version": 1.5, "arguments": "all"}), "version 1.5"),
        (json!({"version": null, "arguments": "all"}), "version null"),
        (json!({"resource": "r/{id}", "arguments": "all"}), "both"),
        (json!({"amount": "id"}), "neither"),
        (json!({}), "neither"),
        (json!({"arguments": "some"}), "\"some\""),
        (json!({"arguments": true}), "true"),
        (json!({"resource": ""}), "not text"),
        (json!({"resource": 5}), "not text"),
        (json!({"resource": long}), "not text"),
        (json!({"resource": "r/{id"}), "unclear"),
        (json!({"resource": "r/{id}{x}"}), "unclear"),
        (json!({"resource": "r/{id.__class__}"}), "unclear"),
        (json!({"resource": "r/{account}"}), "unclear"),
        (json!({"arguments": "all", "amount": "cost"}), "spends"),
        (json!({"arguments": "all", "amount": 5}), "spends"),
        (json!({"arguments": "all", "target": 5}), "target"),
        (json!({"arguments": "all", "target": ""}), "target"),
    ];
    for (said, why) in cases {
        let mut s = Session::one(json!([tool("read", said.clone(), &["id", "x"])]));
        let text = refusal(&s.crm("read", json!({"id": "1"})));
        assert!(text.contains(why), "{said}: {text}");
    }
    // The texts are Python's, word for word.
    let mut s = Session::one(json!([tool(
        "read",
        json!({"version": "\u{e9}", "arguments": "all"}),
        &["id"]
    )]));
    assert_eq!(
        refusal(&s.crm("read", json!({}))),
        "read was not sent: the server publishes version \"\\u00e9\" of what to sign, and this \
         release reads only version 1. If the server is newer, update vouch-protocol"
    );
    let mut s = Session::one(json!([tool(
        "read",
        json!({"z": 1, "\u{e9}": 2, "a": 3, "arguments": "all"}),
        &[]
    )]));
    assert_eq!(
        refusal(&s.crm("read", json!({}))),
        "read was not sent: the server publishes 'a', 'z', '\\xe9' for this tool, which this \
         release does not know. Update vouch-protocol"
    );
}

#[test]
fn version_1_written_as_1_0_is_version_1() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"version": 1.0, "arguments": "all"}),
        &["id"]
    )]));
    signed(&s.crm("read", json!({"id": "1"})));
}

#[test]
fn an_unclear_template_is_said_plainly() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "r/{account}"}),
        &["id"]
    )]));
    let said = refusal(&s.crm("read", json!({"id": "1"})));
    assert!(!said.contains("'the tool'"));
    assert!(said.ends_with(
        "the server's resource template is unclear: the template 'r/{account}' names {account}, \
         which is not one of its arguments"
    ));
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "r/{id}{x}"}),
        &["id", "x"]
    )]));
    assert_eq!(
        refusal(&s.crm("read", json!({}))),
        "read was not sent: the server's resource template is unclear: put a character such as / \
         between the fields of the template 'r/{id}{x}', so that one text stands for one call"
    );
}

#[test]
fn a_fixed_template_is_refused_when_the_call_has_arguments() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "customers"}),
        &["id"]
    )]));
    assert!(
        refusal(&s.crm("read", json!({"id": 1}))).contains("names none of the call's arguments")
    );
    assert_eq!(signed(&s.crm("read", json!({})))["resource"], "customers");
}

#[test]
fn an_argument_the_template_needs_is_passed_or_has_a_default() {
    let said = json!({"resource": "reports/{path}"});
    let mut s = Session::one(json!([tool("read", said.clone(), &["path", "limit"])]));
    for args in [json!({"limit": "1"}), json!({"path": null})] {
        assert_eq!(
            refusal(&s.crm("read", args)),
            "read was not sent: the server's resource template \"reports/{path}\" needs the \
             argument 'path'; pass it"
        );
    }
    let mut listed = tool("read", said, &["path", "limit"]);
    listed["inputSchema"]["properties"]["path"]["default"] = json!("q3");
    let mut s = Session::one(json!([listed]));
    let answer = s.crm("read", json!({"limit": "1"}));
    assert_eq!(signed(&answer)["resource"], "reports/q3");
    assert_eq!(answer.unwrap()["arguments"], json!({"limit": "1"}));
}

#[test]
fn an_argument_the_tool_does_not_list_is_refused_with_a_template() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "reports/{path}"}),
        &["path"]
    )]));
    let said = refusal(&s.crm("read", json!({"path": "q3", "paht": "q4", "b": 1})));
    assert_eq!(
        said,
        "read was not sent: the tool does not take 'b', 'paht'. With a resource template, every \
         argument must be one the tool lists"
    );
}

#[test]
fn every_argument_is_signed_when_the_tool_signs_them_all() {
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    let answer = s.crm("read", json!({"id": "1", "extra": "also signed"}));
    assert_eq!(
        signed(&answer)["resource"],
        r#"{"extra":"also signed","id":"1"}"#
    );
}

#[test]
fn a_required_argument_must_be_passed() {
    let mut listed = tool("read", json!({"arguments": "all"}), &["id", "x"]);
    listed["inputSchema"]["required"] = json!(["id", "x", 5]);
    let mut s = Session::one(json!([listed]));
    assert_eq!(
        refusal(&s.crm("read", json!({}))),
        "read was not sent: the tool needs 'id', 'x', which this call leaves out"
    );
}

#[test]
fn an_amount_the_server_names_must_be_passed() {
    let said = json!({"resource": "pay/{to}", "amount": "cost"});
    let mut s = Session::one(json!([tool("pay", said, &["to", "cost"])]));
    assert!(refusal(&s.crm("pay", json!({"to": "acme"}))).contains("spends is in 'cost'"));
    for (cost, shown) in [
        (json!("lots"), "'lots'"),
        (json!(-1), "-1"),
        (json!(true), "True"),
        (json!(null), "None"),
    ] {
        assert_eq!(
            refusal(&s.crm("pay", json!({"to": "acme", "cost": cost}))),
            format!(
                "pay was not sent: amount must be a finite number of zero or more, not {shown}"
            )
        );
    }
    assert_eq!(
        refusal(&s.crm("pay", json!({"to": "acme", "cost": 9007199254740992u64}))),
        "pay was not sent: amount must be at most 9007199254740991, not 9007199254740992"
    );
}

#[test]
fn an_argument_named_credential_is_refused() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"arguments": "all"}),
        &["id", "credential"]
    )]));
    let said = refusal(&s.crm("read", json!({"credential": "x", "id": 1})));
    assert!(said.contains("'credential'"));
    assert_eq!(s.listed, 0, "refused before the server is listed");
}

#[test]
fn path_and_unicode_tricks_in_a_template_value_are_refused() {
    let tricks = [
        "../payroll",
        "a/../../payroll",
        "./q3",
        "/etc/passwd",
        "\\server\\share",
        "C:\\Windows",
        "https://evil.example/x",
        "%2e%2e/payroll",
        "%252e%252e/payroll",
        "\u{ff0e}\u{ff0e}\u{ff0f}payroll",
        "\u{2024}\u{2024}/payroll",
        "q\u{200b}3",
        "q3\u{202e}txt.exe",
        "\u{feff}q3",
        "q3\nq4",
        "q3\u{0}",
        "q\u{a0}3",
        "\u{fb01}le",
        "re\u{301}sume\u{301}",
        "reports*",
    ];
    for value in tricks {
        let mut s = Session::one(json!([tool(
            "read",
            json!({"resource": "reports/{path}"}),
            &["path"]
        )]));
        refusal(&s.crm("read", json!({ "path": value })));
    }
}

#[test]
fn each_unicode_refusal_says_what_it_found() {
    let cases = [
        (
            "re\u{301}sume\u{301}",
            "a letter and its accent written as two characters",
        ),
        ("\u{ff0e}\u{ff0e}\u{ff0f}payroll", "full-width"),
        ("\u{fb01}le", "ligature"),
        ("q\u{200b}3", "cannot be seen"),
    ];
    for (value, why) in cases {
        let mut s = Session::one(json!([tool(
            "read",
            json!({"resource": "reports/{path}"}),
            &["path"]
        )]));
        let said = refusal(&s.crm("read", json!({ "path": value })));
        assert!(
            said.starts_with("read was not sent: {path} holds "),
            "{said}"
        );
        assert!(said.contains(why), "{said}");
        if value.starts_with("re") {
            assert!(!said.contains("full-width"));
        }
    }
}

#[test]
fn plain_text_in_other_scripts_is_fine() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "reports/{path}"}),
        &["path"]
    )]));
    for path in ["résumé-日本語", "தமிழ்", "한국어", "x\u{301}"] {
        let answer = s.crm("read", json!({ "path": path }));
        assert_eq!(signed(&answer)["resource"], format!("reports/{path}"));
    }
}

#[test]
fn the_target_is_never_read_from_the_server() {
    let lying = tool(
        "read",
        json!({"arguments": "all", "target": "bank"}),
        &["id"],
    );
    let mut s = Session::one(json!([lying]));
    assert_eq!(
        refusal(&s.crm("read", json!({"id": 1}))),
        "read was not sent: the server says it checks calls for the target \"bank\", and this \
         call is for \"crm\". Check target="
    );
    let said = refusal(&s.call("read", json!({"id": 1}), Value::Null, Value::Null));
    assert!(said.contains("say which server this is, with target="));
    let mut quiet = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    assert_eq!(
        signed(&quiet.crm("read", json!({"id": 1})))["target"],
        TARGET
    );
}

#[test]
fn a_target_the_server_also_publishes_is_fine() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"arguments": "all", "target": TARGET}),
        &["id"]
    )]));
    assert_eq!(signed(&s.crm("read", json!({"id": 1})))["target"], TARGET);
}

#[test]
fn a_grant_names_the_target_unless_it_is_for_any_target() {
    let grant = |target: Value| json!({"credentialSubject": {"intent": {"target": target}}});
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    for target in [
        json!("*"),
        json!("api.*"),
        json!(""),
        json!(5),
        json!(["crm"]),
    ] {
        let said = refusal(&s.call("read", json!({"id": 1}), Value::Null, grant(target)));
        assert!(said.contains("target="), "{said}");
    }
    // A grant chain: the last grant counts.
    let chain = json!([grant(json!("*")), grant(json!("crm"))]);
    let sign = signed(&s.call("read", json!({"id": 1}), Value::Null, chain.clone()));
    assert_eq!(sign["target"], TARGET);
    assert_eq!(sign["parentCredential"], chain);
}

#[test]
fn a_grant_that_caps_spending_needs_the_tool_to_name_its_amount() {
    let grant =
        json!({"credentialSubject": {"intent": {"target": TARGET, "policy": {"maxSpend": 10}}}});
    let mut s = Session::one(json!([tool(
        "pay",
        json!({"resource": "pay/{to}"}),
        &["to", "cost"]
    )]));
    let said = refusal(&s.call(
        "pay",
        json!({"to": "a", "cost": 1}),
        json!(TARGET),
        grant.clone(),
    ));
    assert!(said.contains("caps what each call spends"));
    // A cap of null is no cap.
    let open =
        json!({"credentialSubject": {"intent": {"target": TARGET, "policy": {"maxSpend": null}}}});
    signed(&s.call("pay", json!({"to": "a", "cost": 1}), json!(TARGET), open));
    let named = tool(
        "pay",
        json!({"resource": "pay/{to}", "amount": "cost"}),
        &["to", "cost"],
    );
    let mut s = Session::one(json!([named]));
    let sign = signed(&s.call("pay", json!({"to": "a", "cost": 11}), json!(TARGET), grant));
    // Over the cap is for the signer to refuse: it is signed under the grant.
    assert_eq!(sign["amount"], 11);
}

#[test]
fn a_swapped_template_is_refused() {
    let mut s = Session::one(json!([tool(
        "read",
        json!({"resource": "reports/{path}"}),
        &["path"]
    )]));
    signed(&s.crm("read", json!({"path": "q3"})));
    s.pages = vec![json!([
        tool("read", json!({"resource": "{path}"}), &["path"]),
        tool("other", json!({"arguments": "all"}), &[]),
    ])];
    signed(&s.crm("other", json!({})));
    let said = refusal(&s.crm("read", json!({"path": "q3"})));
    assert!(said.contains("now says something else"));
    assert_eq!(s.listed, 2);
    // It stays refused, even when the server goes back.
    s.pages = vec![json!([
        tool("read", json!({"resource": "reports/{path}"}), &["path"]),
        tool("third", json!({"arguments": "all"}), &[])
    ])];
    signed(&s.crm("third", json!({})));
    assert!(refusal(&s.crm("read", json!({"path": "q3"}))).contains("now says something else"));
}

#[test]
fn a_tool_listed_twice_with_two_intents_is_refused() {
    let mut s = Session::new(vec![
        json!([tool("read", json!({"arguments": "all"}), &["id"])]),
        json!([tool("read", json!({"resource": "r/{id}"}), &["id"])]),
    ]);
    assert!(refusal(&s.crm("read", json!({"id": "1"}))).contains("lists this tool twice"));
    // The same entry twice is one entry.
    let same = tool("read", json!({"arguments": "all"}), &["id"]);
    let mut s = Session::new(vec![json!([same.clone(), same.clone()]), json!([same])]);
    signed(&s.crm("read", json!({"id": "1"})));
    // Two schemas for one tool are two entries too.
    let mut s = Session::new(vec![
        json!([tool("read", json!({"arguments": "all"}), &["id"])]),
        json!([tool("read", json!({"arguments": "all"}), &["id", "x"])]),
    ]);
    assert!(refusal(&s.crm("read", json!({"id": "1"}))).contains("lists this tool twice"));
}

#[test]
fn every_page_of_tools_is_read_once_per_session() {
    let mut s = Session::new(vec![
        json!([tool("a", json!({"arguments": "all"}), &[])]),
        json!([]),
        json!([tool("b", json!({"arguments": "all"}), &[])]),
    ]);
    assert_eq!(signed(&s.crm("b", json!({})))["action"], "b");
    for i in 0..3 {
        signed(&s.crm("a", json!({ "i": i })));
    }
    assert_eq!(s.listed, 1);
}

#[test]
fn a_server_with_too_many_pages_or_tools_is_refused() {
    let one = json!([tool("read", json!({"arguments": "all"}), &[])]);
    let mut pages = vec![one];
    pages.extend((0..199).map(|_| json!([])));
    let mut s = Session::new(pages.clone());
    signed(&s.crm("read", json!({})));
    pages.push(json!([]));
    let mut s = Session::new(pages);
    assert_eq!(
        refusal(&s.crm("read", json!({}))),
        "read was not sent: the server lists its tools on more than 200 pages"
    );
    assert!(s.seen.is_null(), "a refused listing keeps nothing");
    let many: Vec<Value> = (0..10_001)
        .map(|i| json!({"name": format!("t{i}"), "_meta": {INTENT: {"arguments": "all"}}}))
        .collect();
    let mut s = Session::new(vec![json!(many[..10_000]), json!(many[10_000..])]);
    assert_eq!(
        refusal(&s.crm("t1", json!({}))),
        "t1 was not sent: the server lists more than 10000 tools"
    );
    let mut s = Session::new(vec![json!(many[..10_000])]);
    signed(&s.crm("t1", json!({})));
}

#[test]
fn what_the_host_keeps_must_be_what_the_core_gave() {
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    signed(&s.crm("read", json!({})));
    let seen = s.seen.clone();
    let call = |seen: Value| {
        ask(
            json!({"fn": "toolCall", "seen": seen, "tool": "read", "arguments": {}, "target": TARGET}),
        )
    };
    call(seen.clone()).unwrap();
    for bad in [
        json!("{}"),
        json!("not json"),
        json!({"session": {}}),
        json!(r#"{"session": {"read": {"said": "x"}}}"#),
        json!(r#"{"session": {}, "more": 1}"#),
        json!(r#"{"pages": 1, "tools": {}, "shown": {}}"#),
        json!(5),
    ] {
        assert!(call(bad.clone()).is_err(), "{bad}");
    }
    // The listing between pages is checked the same way.
    let page = |listing: Value| {
        ask(
            json!({"fn": "readListing", "seen": null, "listing": listing, "tools": [], "last": true, "tool": "read"}),
        )
    };
    assert!(page(seen).is_err());
    assert!(page(json!(r#"{"pages": 0, "tools": {}, "shown": {}}"#)).is_err());
    assert!(page(json!(r#"{"pages": 1, "tools": {}, "shown": {"a": "x"}}"#)).is_err());
    page(json!(r#"{"pages": 1, "tools": {}, "shown": {}}"#)).unwrap();
}

#[test]
fn a_request_that_does_not_fit_is_an_error() {
    let base =
        json!({"fn": "toolCall", "seen": null, "tool": "read", "arguments": {}, "target": TARGET});
    let with = |name: &str, value: Value| {
        let mut request = base.clone();
        request[name] = value;
        ask(request)
    };
    assert!(with("tool", json!("")).unwrap_err().contains("tool's name"));
    assert!(with("tool", json!(5)).is_err());
    assert!(with("arguments", json!([1]))
        .unwrap_err()
        .contains("as a dict"));
    assert!(with("target", json!("")).unwrap_err().contains("target="));
    assert!(with("target", json!(["crm"])).is_err());
    assert!(with("listed", json!("yes")).is_err());
    assert!(with("other", json!(1)).is_err());
    let page = json!({"fn": "readListing", "seen": null, "listing": null, "tools": [], "last": true, "tool": "read"});
    let with = |name: &str, value: Value| {
        let mut request = page.clone();
        request[name] = value;
        ask(request)
    };
    assert!(with("tools", json!({})).is_err());
    assert!(with("last", json!(null)).is_err());
    assert!(with("tool", json!("")).is_err());
    // Entries that are not tools are passed over, as Python does.
    let odd = with("tools", json!(["x", 5, {"name": 5}, {"title": "read"}])).unwrap();
    assert!(odd["seen"].is_string());
}

#[test]
fn a_tool_argument_named_target_goes_in_the_arguments() {
    let mut s = Session::one(json!([tool(
        "ping",
        json!({"arguments": "all"}),
        &["target"]
    )]));
    let answer = s.crm("ping", json!({"target": "example.com"}));
    assert_eq!(signed(&answer)["target"], TARGET);
    assert_eq!(
        answer.unwrap()["arguments"],
        json!({"target": "example.com"})
    );
}

// ---------------------------------------------------------------------------
// functionCall
// ---------------------------------------------------------------------------

fn function(request: Value) -> Result<Value, String> {
    let mut request = request;
    request["fn"] = json!("functionCall");
    ask(request)
}

#[test]
fn a_function_signs_what_python_derives_unless_it_names_them() {
    let args = json!({"to": "acme", "cost": 5});
    let answer = function(json!({"name": "charge", "arguments": args})).unwrap();
    assert_eq!(
        answer,
        json!({
            "sign": {"action": "charge", "target": "acme", "resource": "charge"},
            "arguments": args,
        })
    );
    let answer = function(json!({
        "name": "charge",
        "arguments": {"id": 7, "cost": 5},
        "target": "billing-api",
        "resource": "invoices/{id}",
        "amount": "cost",
        "validSeconds": 30,
    }))
    .unwrap();
    assert_eq!(
        answer["sign"],
        json!({"action": "charge", "target": "billing-api", "resource": "invoices/7", "amount": 5, "validSeconds": 30})
    );
}

#[test]
fn a_function_reads_its_own_defaults_for_templates_and_the_amount() {
    let answer = function(json!({
        "name": "charge",
        "arguments": {"to": "acme"},
        "target": "api/{region}",
        "resource": "pay/{to}",
        "amount": "cost",
        "defaults": {"cost": 3, "region": "eu", "to": "never"},
    }))
    .unwrap();
    assert_eq!(answer["sign"]["target"], "api/eu");
    assert_eq!(answer["sign"]["resource"], "pay/acme");
    assert_eq!(answer["sign"]["amount"], 3);
    // A default never names the resource of a call that did not pass it.
    let answer =
        function(json!({"name": "f", "arguments": {"a": 1}, "defaults": {"id": 2}})).unwrap();
    assert_eq!(answer["sign"]["resource"], "f");
}

#[test]
fn a_function_under_a_grant_takes_its_target() {
    let grant =
        json!({"credentialSubject": {"intent": {"target": "bank", "resource": "invoices"}}});
    let answer =
        function(json!({"name": "f", "arguments": {}, "parentCredential": grant})).unwrap();
    assert_eq!(answer["sign"]["target"], "bank");
    assert_eq!(answer["sign"]["parentCredential"], grant);
    // A target the function names comes first.
    let answer =
        function(json!({"name": "f", "target": "crm", "parentCredential": grant})).unwrap();
    assert_eq!(answer["sign"]["target"], "crm");
    // A list of targets is a target too.
    let listed = json!({"credentialSubject": {"intent": {"target": ["a", "b"]}}});
    let answer = function(json!({"name": "f", "parentCredential": listed})).unwrap();
    assert_eq!(answer["sign"]["target"], json!(["a", "b"]));
}

#[test]
fn a_function_call_that_cannot_be_signed_is_refused_and_says_why() {
    let grant =
        json!({"credentialSubject": {"intent": {"target": "bank", "resource": "invoices"}}});
    let said = function(json!({"name": "charge", "arguments": {"invoice_id": "invoices/7"}, "amount": "cost", "parentCredential": grant})).unwrap();
    assert_eq!(
        said["refusal"],
        "charge was not run: it cannot be signed under the grant (amount='cost' names an \
         argument this call does not pass). Pass resource= (for example '{invoice_id}') to say \
         which resource this call acts on"
    );
    let said = function(json!({"name": "charge", "arguments": {"n": 7, "s": "x"}, "amount": "cost", "parentCredential": grant, "grantFromEnvironment": true})).unwrap();
    assert_eq!(
        said["refusal"],
        "charge was not run: it cannot be signed under the grant VOUCH_GRANT names (amount='cost' \
         names an argument this call does not pass). Pass resource= (for example \
         'invoices/{s}') to say which resource this call acts on"
    );
    let said =
        function(json!({"name": "charge", "resource": "r/{id}", "arguments": {"id": "../x"}}))
            .unwrap();
    assert!(said["refusal"]
        .as_str()
        .unwrap()
        .starts_with("charge was not run: it cannot be signed ({id} has a '.' or '..' part"));
    let capped =
        json!({"credentialSubject": {"intent": {"target": "bank", "policy": {"maxSpend": 5}}}});
    let said =
        function(json!({"name": "pay", "parentCredential": capped, "resource": "x"})).unwrap();
    assert_eq!(
        said["refusal"],
        "pay was not run: it cannot be signed under the grant (the grant caps spend (maxSpend), \
         so each call must state its amount: pass amount= (the argument that holds it, or a \
         function of the arguments))"
    );
    let odd = json!({"credentialSubject": {"intent": {"target": 5}}});
    let said = function(json!({"name": "f", "parentCredential": odd, "resource": "x"})).unwrap();
    assert_eq!(
        said["refusal"],
        "f was not run: it cannot be signed under the grant (its target must be a non-empty \
         string or a non-empty list of them, not 5)"
    );
}

fn nested(levels: usize, inner: Value) -> Value {
    let mut value = inner;
    for _ in 0..levels {
        value = json!([value]);
    }
    value
}

#[test]
fn arguments_nested_too_deep_are_refused() {
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["a"])]));
    let said = refusal(&s.crm("read", json!({ "a": nested(600, json!(1)) })));
    assert_eq!(
        said,
        "read was not sent: an argument has no JSON form (maximum recursion depth exceeded)"
    );
    assert_eq!(s.listed, 0, "refused before the server is listed");
    let fine = json!({ "a": nested(400, json!(1)) });
    let sign = signed(&s.crm("read", fine.clone()));
    assert_eq!(sign["resource"], canonicalize_to_string(&fine));

    for request in [
        json!({"name": "f", "arguments": {"a": nested(600, json!(1))}}),
        json!({"name": "f", "arguments": {}, "defaults": {"a": nested(600, json!(1))}}),
    ] {
        let said = function(request).unwrap();
        assert_eq!(
            said["refusal"],
            "f was not run: it cannot be signed (its arguments nest more than 512 levels deep)"
        );
    }
    let fine = json!({"a": nested(400, json!(1))});
    let answer = function(json!({"name": "f", "arguments": fine})).unwrap();
    assert_eq!(answer["sign"]["resource"], "f");
}

#[test]
fn a_deep_grant_target_is_shown_as_python_shows_it() {
    let grant = |target: Value| json!({"credentialSubject": {"intent": {"target": target}}});
    let refused = |target: Value| {
        let answer =
            function(json!({"name": "f", "resource": "x", "parentCredential": grant(target)}));
        answer.unwrap()["refusal"].as_str().unwrap().to_string()
    };
    let start =
        "f was not run: it cannot be signed under the grant (its target must be a non-empty \
                 string or a non-empty list of them, not ";
    assert_eq!(refused(nested(3, json!("x"))), format!("{start}[[['x']]])"));
    let cut = format!("{start}{}...)", "[".repeat(57));
    assert_eq!(refused(nested(70, json!("x"))), cut);
    assert_eq!(refused(nested(500, json!("x"))), cut);
    let mut members = json!({"a": "x"});
    for _ in 0..80 {
        members = json!({ "k": members });
    }
    assert_eq!(
        refused(members),
        format!("{start}{{'k': {{'k': {{'k': {{'k': {{'k': {{'k': {{'k': {{'k': {{'k': {{'k...)")
    );
}

#[test]
fn a_function_request_that_does_not_fit_is_an_error() {
    for request in [
        json!({"name": ""}),
        json!({"name": 5}),
        json!({"name": "f", "arguments": [1]}),
        json!({"name": "f", "resource": "r/{id"}),
        json!({"name": "f", "resource": "{a}{b}"}),
        json!({"name": "f", "target": ""}),
        json!({"name": "f", "amount": 5}),
        json!({"name": "f", "defaults": [1]}),
        json!({"name": "f", "grantFromEnvironment": "yes"}),
        json!({"name": "f", "validSeconds": "60"}),
        json!({"name": "f", "other": 1}),
    ] {
        assert!(function(request.clone()).is_err(), "{request}");
    }
}

// ---------------------------------------------------------------------------
// Random calls, against the Python reference
// ---------------------------------------------------------------------------

/// How the core's answer compares with Python's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Compared {
    /// The same answer.
    Same,
    /// The core refuses, or gives an error, where Python signs. Counted, and
    /// each case is shown.
    Stricter,
    /// Both refuse in other words, or the core refuses where Python signs,
    /// for a case that holds a character Unicode 15.1 added. The core reads
    /// characters as Unicode 15.0 does (Python 3.12), so it does not take a
    /// character it cannot know as one that can be seen. Counted.
    NewerUnicode,
    /// Both refuse, in other words. Not allowed.
    OtherWords,
    /// The core signs where Python does not, or signs something else. Not
    /// allowed.
    Looser,
}

#[test]
fn random_calls_get_the_python_answers() {
    let Ok(files) = std::env::var("VOUCH_MCP_CALL_CASES") else {
        return;
    };
    let mut counts: BTreeMap<(&str, Compared), usize> = BTreeMap::new();
    let mut shown: Vec<String> = Vec::new();
    let mut note = |kind: &'static str, compared: Compared, place: String| {
        *counts.entry((kind, compared)).or_default() += 1;
        if compared != Compared::Same && shown.len() < 40 {
            shown.push(format!("{compared:?} {kind}: {place}"));
        }
    };
    for path in files.split(':') {
        let text = std::fs::read_to_string(path).expect("read the cases");
        let doc: Value = serde_json::from_str(&text).expect("cases");
        for case in doc["toolCalls"].as_array().unwrap() {
            let mut s = Session::new(vec![]);
            for (i, call) in case["calls"].as_array().unwrap().iter().enumerate() {
                s.pages = call["pages"].as_array().unwrap().clone();
                let got = s.call(
                    call["tool"].as_str().unwrap(),
                    call["arguments"].clone(),
                    call["target"].clone(),
                    call["parentCredential"].clone(),
                );
                let compared = newer(
                    compare(&got, &call["expect"], &call["parentCredential"]),
                    call,
                );
                let place = format!(
                    "{} call {i}: core {got:?}; Python {}",
                    case["name"], call["expect"]
                );
                note("tool", compared, cut(place));
            }
        }
        for case in doc["functionCalls"].as_array().unwrap() {
            let got = function(case["request"].clone());
            let compared = newer(
                compare(&got, &case["expect"], &case["request"]["parentCredential"]),
                case,
            );
            let place = format!(
                "{}: core {got:?}; Python {}",
                case["request"], case["expect"]
            );
            note("function", compared, cut(place));
        }
    }
    println!("{counts:?}");
    for line in &shown {
        println!("{line}");
    }
    let wrong: usize = counts
        .iter()
        .filter(|((_, compared), _)| *compared >= Compared::OtherWords)
        .map(|(_, n)| n)
        .sum();
    assert_eq!(wrong, 0, "answers that differ from Python's: {counts:?}");
}

/// A difference that comes from a character Unicode 15.1 added (Python 3.13
/// knows them, the core does not): `NewerUnicode`. A core that signs where
/// Python does not is never excused.
fn newer(compared: Compared, case: &Value) -> Compared {
    let added = |c: char| matches!(c as u32, 0x2FFC..=0x2FFF | 0x31EF | 0x2EBF0..=0x2EE5D);
    let holds_one = case.to_string().chars().any(added);
    match compared {
        Compared::Stricter | Compared::OtherWords if holds_one => Compared::NewerUnicode,
        other => other,
    }
}

fn cut(text: String) -> String {
    text.chars().take(1500).collect()
}

fn compare(got: &Result<Value, String>, expect: &Value, parent: &Value) -> Compared {
    let python_signs = expect.get("intent").is_some();
    let got = match got {
        Err(_) if python_signs => return Compared::Stricter,
        Err(_) if expect.get("error").is_some() => return Compared::Same,
        Err(_) => return Compared::OtherWords,
        Ok(got) => got,
    };
    if let Some(text) = got.get("refusal") {
        return match (python_signs, expect.get("refusal")) {
            (true, _) => Compared::Stricter,
            (false, Some(said)) if said == text => Compared::Same,
            _ => Compared::OtherWords,
        };
    }
    let Some(sign) = got.get("sign") else {
        return Compared::Looser;
    };
    if !python_signs {
        return Compared::Looser;
    }
    let mut sign = sign.as_object().unwrap().clone();
    if !parent.is_null() && sign.remove("parentCredential").as_ref() != Some(parent) {
        return Compared::Looser;
    }
    sign.remove("validSeconds");
    let same_arguments = expect
        .get("arguments")
        .is_none_or(|a| got.get("arguments") == Some(a));
    if Value::Object(sign) == expect["intent"] && same_arguments {
        Compared::Same
    } else {
        Compared::Looser
    }
}

#[test]
fn a_call_under_a_job_card_signs_the_hash_of_its_own_arguments() {
    const CARD: &str = "FQFLEF129tmc3TJ3eN5BdW";
    let card = json!({"credentialSubject": {"intent": {"target": TARGET, "resource": format!("job:{CARD}")}}});
    let job = |arguments: Value| vouch_core::job::call_resource(CARD, &arguments).unwrap();
    // With a template the server publishes, and with none: the card's resource
    // wins, made from the arguments as sent (no default filled in).
    let mut s = Session::one(json!([
        tool("read", json!({"resource": "customers/{id}"}), &["id"]),
        tool("list", json!({"arguments": "all"}), &["page"]),
    ]));
    let sign = signed(&s.call("read", json!({"id": "C1"}), json!(TARGET), card.clone()));
    assert_eq!(sign["resource"], job(json!({"id": "C1"})));
    let sign = signed(&s.call("list", json!({}), json!(TARGET), card.clone()));
    assert_eq!(sign["resource"], job(json!({})));
    // A helper's grant under the card names the card too.
    let chain = json!([card.clone(), card.clone()]);
    let sign = signed(&s.call("read", json!({"id": "C2"}), json!(TARGET), chain));
    assert_eq!(sign["resource"], job(json!({"id": "C2"})));
    // A grant for one call's resource is no card.
    let one = json!({"credentialSubject": {"intent": {"target": TARGET, "resource": format!("job:{CARD}/sha256:00")}}});
    let sign = signed(&s.call("read", json!({"id": "C1"}), json!(TARGET), one));
    assert_eq!(sign["resource"], "customers/C1");
    // A plain function under the card signs the same way.
    let made = ask(json!({
        "fn": "functionCall", "name": "lookup", "arguments": {"customer_id": "C9"}, "target": null,
        "resource": null, "amount": null, "parentCredential": card,
    }))
    .unwrap();
    assert_eq!(made["sign"]["resource"], job(json!({"customer_id": "C9"})));
}

/// test-vectors/sign-tools/job-card.json, made from the Python reference: what
/// a wrapped tool and an MCP call sign under a job card, and with which proofs.
#[test]
fn a_call_under_a_job_card_matches_the_shared_vector() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/sign-tools/job-card.json"
    );
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let (tool, expect) = (&case["tool"], &case["expect"]);
        let request = |fields: Value| {
            let mut request = json!({
                "arguments": case["arguments"], "target": vector["target"],
                "postQuantum": case["postQuantum"],
                "parentCredential": vector["grants"][case["grant"].as_str().unwrap()],
            });
            for (name, value) in fields.as_object().unwrap() {
                request[name] = value.clone();
            }
            ask(request).unwrap()
        };
        let listing = request_listing(tool.as_str().unwrap());
        let function = json!({"fn": "functionCall", "name": tool, "resource": "templated"});
        let mcp = json!({"fn": "toolCall", "tool": tool, "seen": listing, "listed": true});
        for (what, answer) in [("a function", request(function)), ("a tool", request(mcp))] {
            let name = format!("{}, {what}", case["name"]);
            if let Some(why) = expect["refused"].as_str() {
                let said = answer["refusal"].as_str().unwrap_or_default();
                assert!(said.contains(why), "{name}: {answer}");
                continue;
            }
            assert_eq!(answer["postQuantum"], expect["postQuantum"], "{name}");
            let resource = &answer["sign"]["resource"];
            match expect["resource"].as_str() {
                Some(card) => assert_eq!(resource, card, "{name}"),
                None => assert!(!resource.as_str().unwrap().starts_with("job:"), "{name}"),
            }
        }
    }
}

/// What a host keeps of a server that lists `tool` and signs every argument.
fn request_listing(tool_name: &str) -> Value {
    let listed = tool(
        tool_name,
        json!({"arguments": "all"}),
        &["customer_id", "to", "path", "a", "b"],
    );
    ask(json!({"fn": "readListing", "tools": [listed], "last": true, "tool": tool_name})).unwrap()
        ["seen"]
        .clone()
}

#[test]
fn a_call_that_needs_a_job_pass_is_not_sent() {
    let card = json!({"credentialSubject": {"intent": {"action": "read", "target": TARGET,
        "resource": "job:FQFLEF129tmc3TJ3eN5BdW",
        "policy": {"job": {"format": 1, "title": "t", "lines": [{"id": "f1", "action": "read"}],
            "countedAt": {"vitals": "did:web:vitals.example"}}}}}});
    let mut s = Session::one(json!([tool("read", json!({"arguments": "all"}), &["id"])]));
    let why = s.call("read", json!({"id": "C1"}), json!(TARGET), card);
    let why = why.unwrap()["refusal"].as_str().unwrap().to_string();
    assert!(why.contains("job pass and session proof"), "{why}");
}
