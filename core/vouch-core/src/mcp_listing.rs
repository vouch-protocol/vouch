//! What an MCP server publishes about its tools, and what to sign for a call
//! to one of them, or to a plain function.
//!
//! A call to an MCP tool is signed for exactly what the server publishes for
//! that tool, in `_meta["com.vouch-protocol/intent"]` of its `tools/list`
//! entry:
//!
//! - `{"resource": "customers/{id}"}`: the template, filled from the call's
//!   arguments the way the guard fills it.
//! - `{"arguments": "all"}`: the canonical JSON (JCS) of every argument, which
//!   is what a guarded tool checks by default.
//!
//! Either may say `"amount": "<argument>"`, the argument that holds what the
//! call spends. Nothing is guessed. When the server says nothing for the tool,
//! or something unclear, or the call does not fit it, the call is refused.
//! The target is the caller's, or the one its grant is for. It is never read
//! from the server, so a server cannot ask for a credential that another
//! server accepts.
//!
//! The host asks in this order:
//!
//! 1. `toolCall`. When `seen` holds nothing for the tool, the answer is
//!    `{"list": true}`.
//! 2. `readListing` for each page of `tools/list`, in order, until the page
//!    with no next cursor (an empty cursor counts as none). Each page but the
//!    last gives `listing`, which goes in with the next page. The last page
//!    gives the new `seen`, which the host keeps for the session.
//! 3. `toolCall` again, with `"listed": true`.
//!
//! The first entry read for a tool stays for the session. A server that later
//! says something else for it gets nothing more for that tool.
//!
//! The messages are those of the Python reference (`vouch/_mcp_sign.py`,
//! `vouch/_mcp_call.py` and `vouch/autosign.py`), word for word.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::call_text::{field_names, fill_template, fixed_texts, takes_others, template_problem};
use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, py_repr_str, truthy};
use crate::jcs;
use crate::job::Takes;
use crate::nesting::Nested;
use crate::py_json_line::{self, Style};
use crate::py_printable::is_printable;
use crate::rule_request::object;
use crate::rule_text::py_str;
use crate::text_form::{text_problem, TextProblem};

/// Where a listed tool says what to sign for a call to it.
const INTENT_META_KEY: &str = "com.vouch-protocol/intent";
/// Where a guarded server reads a credential sent as an argument.
const CREDENTIAL_ARG: &str = "credential";
/// The most pages of tools, and tools, one listing reads.
const MAX_PAGES: u64 = 200;
const MAX_TOOLS: usize = 10_000;
/// The longest resource template a listing signs for, in characters.
const MAX_TEMPLATE: usize = 4096;
/// The most rounds one call may take, and the most of them that answer
/// nothing, on MCP 2.x.
const MAX_ROUNDS: u64 = 3;
const MAX_STATE_ONLY_ROUNDS: u64 = 1;
/// How long each credential for one MCP call stays valid.
const VALID_SECONDS: u64 = 60;
/// The largest amount: the largest whole number every language reads exactly.
const MAX_AMOUNT: u64 = crate::attenuation::MAX_SAFE_INTEGER as u64;
/// The target of a function call when nothing else names one.
const DEFAULT_TARGET: &str = "agent:tool-call";
/// The keys a published intent may hold. `target` is compared, never used.
const KNOWN_KEYS: [&str; 5] = ["version", "resource", "arguments", "amount", "target"];
/// How deep a value may nest: what a server lists, the arguments of one
/// call, and a function's own defaults. Python cannot write a value much
/// deeper than this as JSON.
const MAX_NESTING: usize = 512;
/// How many levels of a value a message shows. A message shows at most 60
/// characters, and each level takes at least one.
const SHOWN_LEVELS: usize = 64;

const CHANGED: &str = "the server now says something else to sign for this tool than it said \
                       first in this session. Open a new session if the change is expected";
const TWICE: &str = "the server lists this tool twice, and says two different things about it";
const NOTHING: &str = "the server publishes nothing about what to sign for this tool, so it \
                       cannot be signed. Ask its owner to update the server's guard to the \
                       current Vouch Protocol, which publishes it for each guarded tool, and to \
                       give the tool's resource and amount as a template and an argument name, \
                       which a client can read, in place of a function";
const SAY_TARGET: &str = "say which server this is, with target= (the name its policy checks \
                          calls against, by default the server's own name). It is never read \
                          from the server, so that a credential for one server cannot be used \
                          at another";
const NEEDS_JOB_PASS: &str = "a vitals service counts the calls under this job card, so each one \
                              needs the agent's job pass and session proof beside it. Sign the \
                              call on its own under the card, and send both with it in _meta";
const TOO_DEEP: &str = "an argument has no JSON form (maximum recursion depth exceeded)";
const WIDE_ARGUMENT: &str = "an argument holds a whole number outside the 64-bit range, which has \
                             no exact JSON reading: write it as text";
const CREDENTIAL_GIVEN: &str = "it has an argument named 'credential', which is where a guarded \
                                server reads a credential. The credential goes in the call's \
                                _meta by itself";

// ---------------------------------------------------------------------------
// readListing
// ---------------------------------------------------------------------------

/// One page of the server's `tools/list`.
///
/// `{"fn": "readListing", "seen": text | null, "listing": text | null,
/// "tools": [the page's tools, as the server wrote them], "last": bool,
/// "tool": the name of the tool the call is for}` to `{"listing": text}`
/// (a page with a next cursor), `{"seen": text}` (the last page), or
/// `{"refusal": text}` (the server lists more than 10,000 tools, or more than
/// 200 pages). `listing` is null for the first page. A refusal leaves `seen`
/// as it was.
pub(crate) fn read_listing_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seen", "listing", "tools", "last", "tool"])?;
    let tool = tool_name(members)?;
    let Some(Value::Array(tools)) = members.get("tools") else {
        return Err(bad(
            "\"tools\" must be the list of tools on one page of tools/list",
        ));
    };
    let Some(Value::Bool(last)) = members.get("last") else {
        return Err(bad(
            "\"last\" must be true or false: true for the page with no next cursor",
        ));
    };
    let mut seen = Seen::read(members.get("seen"))?;
    let mut listing = Listing::read(members.get("listing"))?;
    let not_sent = format!("{tool} was not sent");
    listing.pages += 1;
    for listed in tools {
        let Some(listed) = listed.as_object() else {
            continue;
        };
        let Some(Value::String(name)) = listed.get("name") else {
            continue;
        };
        let said = listed
            .get("_meta")
            .and_then(Value::as_object)
            .and_then(|meta| meta.get(INTENT_META_KEY))
            .unwrap_or(&Value::Null);
        let schema = listed.get("inputSchema").unwrap_or(&Value::Null);
        let shown = digest(&format!("[{}, {}]", canonical(said)?, canonical(schema)?));
        match listing.shown.get(name) {
            Some(first) if *first != shown => {
                if let Some(entry) = listing.tools.get_mut(name) {
                    entry.kind = Kind::Unclear(TWICE.into());
                }
            }
            Some(_) => {}
            None => {
                let entry = Entry {
                    said: digest(&canonical(said)?),
                    kind: read_entry(listed, said)?,
                };
                listing.tools.insert(name.clone(), entry);
                listing.shown.insert(name.clone(), shown);
            }
        }
        if listing.tools.len() > MAX_TOOLS {
            return Ok(refusal(
                &not_sent,
                &format!("the server lists more than {MAX_TOOLS} tools"),
            ));
        }
    }
    if !last {
        if listing.pages >= MAX_PAGES {
            return Ok(refusal(
                &not_sent,
                &format!("the server lists its tools on more than {MAX_PAGES} pages"),
            ));
        }
        return Ok(json!({ "listing": listing.write() }));
    }
    // The first entry read for a tool stays for the session.
    for (name, entry) in listing.tools {
        match seen.tools.get_mut(&name) {
            None => {
                seen.tools.insert(name, entry);
            }
            Some(first) if first.said != entry.said => first.kind = Kind::Unclear(CHANGED.into()),
            Some(_) => {}
        }
    }
    Ok(json!({ "seen": seen.write() }))
}

/// What a listed tool publishes, read as Python's `_read_entry` reads it: what
/// to sign for it, or why that is unclear.
fn read_entry(listed: &Map<String, Value>, said: &Value) -> Result<Kind> {
    fn unclear(why: String) -> Result<Kind> {
        Ok(Kind::Unclear(why))
    }
    let said = match said {
        Value::Null => return unclear(NOTHING.into()),
        Value::Object(said) => said,
        _ => return unclear("what the server publishes for this tool is not a JSON object".into()),
    };
    let mut unknown: Vec<&String> = said
        .keys()
        .filter(|key| !KNOWN_KEYS.contains(&key.as_str()))
        .collect();
    unknown.sort();
    if !unknown.is_empty() {
        let shown: Vec<String> = unknown
            .iter()
            .map(|key| ascii_only(&py_repr_str(key)))
            .collect();
        return unclear(format!(
            "the server publishes {} for this tool, which this release does not know. Update \
             vouch-protocol",
            cut(shown.join(", "))
        ));
    }
    if let Some(version) = said.get("version") {
        // JSON has one kind of number, so 1.0 is version 1.
        if version.as_f64() != Some(1.0) {
            return unclear(format!(
                "the server publishes version {} of what to sign, and this release reads only \
                 version 1. If the server is newer, update vouch-protocol",
                cut(dumps(version, true)?)
            ));
        }
    }
    let schema = listed.get("inputSchema").and_then(Value::as_object);
    let properties = schema
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object);
    let mut names: Vec<String> = properties
        .into_iter()
        .flatten()
        .map(|(n, _)| n.clone())
        .collect();
    if guard_credential(schema) {
        names.retain(|name| name != CREDENTIAL_ARG);
    }
    names.sort();
    let required: Vec<String> = schema
        .and_then(|s| s.get("required"))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let resource = match (said.get("resource"), said.get("arguments")) {
        (Some(_), Some(_)) | (None, None) => {
            let which = if said.contains_key("resource") {
                "both"
            } else {
                "neither"
            };
            return unclear(format!(
                "the server should publish either a resource template or that all the \
                 arguments are signed, and it publishes {which}"
            ));
        }
        (None, Some(all)) => {
            if all.as_str() != Some("all") {
                return unclear(format!(
                    "the server publishes arguments = {}, and only \"all\" is known",
                    cut(dumps(all, true)?)
                ));
            }
            None
        }
        (Some(template), None) => {
            let fits = template
                .as_str()
                .filter(|t| !t.is_empty() && t.chars().count() <= MAX_TEMPLATE);
            let Some(template) = fits else {
                return unclear(format!(
                    "the server's resource template for this tool is not text of 1 to \
                     {MAX_TEMPLATE} characters"
                ));
            };
            if let Some(why) = unclear_template(template, &names) {
                return unclear(format!("the server's resource template is unclear: {why}"));
            }
            Some(template.to_string())
        }
    };
    let amount = match said.get("amount") {
        None => None,
        Some(Value::String(amount)) if names.contains(amount) => Some(amount.clone()),
        Some(other) => {
            return unclear(format!(
                "the server says what a call spends is in {}, which is not one of the tool's \
                 arguments",
                cut(dumps(other, true)?)
            ))
        }
    };
    let target = match said.get("target") {
        None => None,
        Some(Value::String(target)) if !target.is_empty() => Some(target.clone()),
        Some(_) => {
            return unclear("the server publishes a target for this tool that is not text".into())
        }
    };
    Ok(Kind::Listed(Listed {
        resource,
        amount,
        target,
        defaults: defaults(properties),
        names,
        open: takes_others(listed.get("inputSchema")),
        required,
    }))
}

/// Why a template the server publishes cannot be used for this tool, in the
/// words of Python's `check_resource` with the tool's name left out.
fn unclear_template(template: &str, names: &[String]) -> Option<String> {
    if let Some(problem) = template_problem(template) {
        let problem = problem.replacen("the resource template ", "the template ", 1);
        return Some(template_shown(problem, template));
    }
    let unknown = field_names(template)
        .into_iter()
        .find(|field| !names.iter().any(|name| name == field));
    if let Some(unknown) = unknown {
        return Some(format!(
            "the template {} names {}, which is not one of its arguments",
            published(template),
            field_shown(unknown)
        ));
    }
    fixed_text_problem(template)
}

/// Why the template's own text, the part around its fields, cannot be signed
/// as it is: the same checks a value put in a field gets.
fn fixed_text_problem(template: &str) -> Option<String> {
    let pieces = fixed_texts(template);
    let what = if pieces.iter().any(|piece| piece.contains('*')) {
        "has '*' in its own text, which a rule reads as a pattern for many names"
    } else {
        match pieces.iter().find_map(|piece| text_problem(piece))? {
            TextProblem::Unseen => {
                "has a character in its own text that cannot be seen (a control character, a \
                 line break or an invisible mark), so it may not be read as it looks"
            }
            TextProblem::TwoForms => {
                "writes a letter and its accent as two characters in its own text. Unicode \
                 also writes them as one (NFC), so the same word could be two different texts"
            }
            TextProblem::ReadAsAnother => {
                "has a character in its own text that Unicode reads as another one (such as a \
                 full-width / or . or a ligature), so it may be read as something else"
            }
        }
    };
    Some(format!("the template {} {what}", published(template)))
}

/// Whether the `credential` argument of a tool's schema is the caller's
/// credential: a guard adds it as text that may be left out.
fn guard_credential(schema: Option<&Map<String, Value>>) -> bool {
    let Some(schema) = schema else {
        return false;
    };
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return false;
    };
    let text = properties
        .get(CREDENTIAL_ARG)
        .and_then(Value::as_object)
        .is_some_and(|field| field.get("type").and_then(Value::as_str) == Some("string"));
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter()
                .any(|name| name.as_str() == Some(CREDENTIAL_ARG))
        });
    text && !required
}

/// The default of each argument the schema gives one that is not null.
fn defaults(properties: Option<&Map<String, Value>>) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, field) in properties.into_iter().flatten() {
        if let Some(default) = field.get("default").filter(|v| !v.is_null()) {
            out.insert(name.clone(), default.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// toolCall
// ---------------------------------------------------------------------------

/// What to sign for one call to an MCP tool.
///
/// `{"fn": "toolCall", "seen": text | null, "tool": text, "arguments": {...} |
/// null, "target": text | null, "parentCredential"?: grant or grant chain,
/// "listed"?: bool, "postQuantum"?: bool | null}` to one of:
///
/// - `{"list": true}`: `seen` holds nothing for the tool. Read the listing
///   with `readListing`, then ask again with `"listed": true`.
/// - `{"refusal": text}`: the call is not sent, and the text says why.
/// - `{"sign": {"action", "target", "resource", "amount"?, "validSeconds",
///   "parentCredential"?}, "arguments": {...}, "rounds": {...}}`: hand `sign`
///   to the `sign` rule and send the call with exactly these `arguments`.
///   `rounds` holds the limits for the rounds of one call on MCP 2.x and the
///   words for a later round that is not sent.
///
/// `target` null takes the target of the grant. A call to `tool` with a
/// target the server publishes too must name the same one.
///
/// With `postQuantum` in the request, the answer to sign holds `postQuantum`
/// too (see [`chosen_post_quantum`]). Under a job card the call signs the hash
/// of its own arguments, and one the card does not allow is refused. So is one
/// under a card that a vitals service counts: it needs a job pass and a session
/// proof beside it, which the hosts of this rule do not have.
pub(crate) fn tool_call_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "seen",
            "tool",
            "arguments",
            "target",
            "parentCredential",
            "listed",
            "postQuantum",
        ],
    )?;
    let tool = tool_name(members)?;
    let given = arguments(members, "call() takes the arguments as a dict, or by name")?;
    let target = match members.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(target)) if !target.is_empty() => Some(target.clone()),
        Some(_) => {
            return Err(bad(
                "target= must be the target's name as text, such as \"crm\"",
            ))
        }
    };
    let listed_now = match members.get("listed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(listed)) => *listed,
        Some(_) => return Err(bad("\"listed\" must be true or false")),
    };
    let seen = Seen::read(members.get("seen"))?;
    let parent = members.get("parentCredential").filter(|v| !v.is_null());
    let post_quantum = chosen_post_quantum(members, parent)?;
    let not_sent = format!("{tool} was not sent");

    let target = match target {
        Some(target) => target,
        None => match granted_intent(parent).and_then(|intent| intent.get("target")) {
            Some(Value::String(granted)) if !granted.is_empty() && !granted.contains('*') => {
                granted.clone()
            }
            _ => return Ok(refusal(&not_sent, SAY_TARGET)),
        },
    };
    if given.contains_key(CREDENTIAL_ARG) {
        return Ok(refusal(&not_sent, CREDENTIAL_GIVEN));
    }
    if given.nests_past(MAX_NESTING) {
        return Ok(refusal(&not_sent, TOO_DEEP));
    }
    if given.values().any(wide_argument) {
        return Ok(refusal(&not_sent, WIDE_ARGUMENT));
    }
    let Some(entry) = seen.tools.get(tool) else {
        if listed_now {
            let why = format!("the server lists no tool named {}", py_repr_str(tool));
            return Ok(refusal(&not_sent, &why));
        }
        return Ok(json!({ "list": true }));
    };
    let listed = match &entry.kind {
        Kind::Unclear(why) => return Ok(refusal(&not_sent, why)),
        Kind::Listed(listed) => listed,
    };
    if let Some(published) = listed.target.as_deref().filter(|t| *t != target) {
        let why = format!(
            "the server says it checks calls for the target {}, and this call is for {}. Check \
             target=",
            cut(quote(published, true)),
            quote(&target, false)
        );
        return Ok(refusal(&not_sent, &why));
    }
    if parent.is_some_and(crate::job::needs_job_pass) {
        return Ok(refusal(&not_sent, NEEDS_JOB_PASS));
    }
    match strict_intent(tool, &target, listed, &given, parent) {
        Err(why) => Ok(refusal(&not_sent, &why)),
        Ok((resource, amount)) => {
            let mut sign = json!({
                "action": tool,
                "target": target,
                "resource": resource,
                "validSeconds": VALID_SECONDS,
            });
            if let Some(amount) = amount {
                sign["amount"] = amount;
            }
            if let Some(parent) = parent {
                sign["parentCredential"] = parent.clone();
            }
            let too_many = format!(
                "the next round of {tool} was not sent: the server asked for more rounds than \
                 one call may take ({MAX_ROUNDS} in all, and at most {MAX_STATE_ONLY_ROUNDS} \
                 with nothing to answer), so it gets no more credentials. The rounds before \
                 were sent"
            );
            let mut answer = json!({
                "sign": sign,
                "arguments": given,
                "rounds": {
                    "most": MAX_ROUNDS,
                    "mostWithoutAnswers": MAX_STATE_ONLY_ROUNDS,
                    "tooMany": too_many,
                    "notSent": format!("the next round of {tool} was not sent"),
                },
            });
            if let Some(chosen) = post_quantum {
                answer["postQuantum"] = json!(chosen);
            }
            Ok(answer)
        }
    }
}

/// Whether an argument holds a float JSON cannot send as it is signed: the
/// rule of a signed document and the audit trail (Python's
/// `check_whole_numbers(..., floats=True)`), and a whole float from 1e21 up
/// too, as TypeScript refuses it: JavaScript and Go read it as the same
/// number as its digits. A whole number past 64 bits never gets this far.
fn wide_argument(value: &Value) -> bool {
    match value {
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap_or(0.0);
            crate::audit_trail::first_wide_float(value).is_some()
                || (f.fract() == 0.0 && !(-(2f64.powi(63))..2f64.powi(64)).contains(&f))
        }
        Value::Array(items) => items.iter().any(wide_argument),
        Value::Object(members) => members.values().any(wide_argument),
        _ => false,
    }
}

/// The checks of Python's `check_strictly`, then the resource and the amount
/// of the call, or why the call does not fit what the server publishes.
fn strict_intent(
    tool: &str,
    target: &str,
    listed: &Listed,
    given: &Map<String, Value>,
    parent: Option<&Value>,
) -> core::result::Result<(String, Option<Value>), String> {
    let missing: Vec<&String> = listed
        .required
        .iter()
        .filter(|r| !given.contains_key(*r))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the tool needs {}, which this call leaves out",
            names_shown(&missing)
        ));
    }
    let mut values = listed.defaults.clone();
    values.extend(given.iter().map(|(k, v)| (k.clone(), v.clone())));
    // Under a job card the call signs its own arguments, so no template is
    // filled, and it fits the arguments the tool lists.
    let takes = Takes {
        listed: Some(&listed.names),
        any: listed.open,
    };
    let card = under_card(parent, tool, &json!(target), given, takes)?;
    if let Some(template) = listed.resource.as_ref().filter(|_| card.is_none()) {
        let mut extra: Vec<&String> = given
            .keys()
            .filter(|name| listed.names.binary_search(name).is_err())
            .collect();
        extra.sort();
        if !extra.is_empty() {
            return Err(format!(
                "the tool does not take {}. With a resource template, every argument must be \
                 one the tool lists",
                names_shown(&extra)
            ));
        }
        let fields = field_names(template);
        if !given.is_empty() && fields.is_empty() {
            return Err(
                "the server's resource template for this tool names none of the call's \
                        arguments, so a credential for it would cover any arguments"
                    .into(),
            );
        }
        for field in fields {
            let Some(value) = values.get(field).filter(|v| !v.is_null()) else {
                return Err(format!(
                    "the server's resource template {} needs the argument {}; pass it",
                    cut(quote(template, true)),
                    cut(py_repr_str(field))
                ));
            };
            let text = field_text(value, field)?;
            match text_problem(&text) {
                None => {}
                Some(TextProblem::Unseen) => {
                    return Err(format!(
                        "{} holds a character that cannot be seen (a control character, a line \
                         break or an invisible mark), so it may not be read as it looks",
                        field_shown(field)
                    ))
                }
                Some(TextProblem::TwoForms) => {
                    return Err(format!(
                        "{} holds a letter and its accent written as two characters (such as \
                         e and a separate accent mark), which Unicode also writes as one, so \
                         the same word could be two different texts. Write each accented \
                         letter as one character (Unicode NFC)",
                        field_shown(field)
                    ))
                }
                Some(TextProblem::ReadAsAnother) => {
                    return Err(format!(
                        "{} holds a character that Unicode reads as another one (such as a \
                         full-width / or . or a ligature), so it may be read as something else. \
                         Write it with the usual characters",
                        field_shown(field)
                    ))
                }
            }
        }
    }
    if let Some(amount) = &listed.amount {
        if !given.contains_key(amount) && !listed.defaults.contains_key(amount) {
            return Err(format!(
                "the server says what a call spends is in {}; pass it",
                cut(ascii_only(&py_repr_str(amount)))
            ));
        }
    } else if granted_max_spend(parent) {
        return Err(
            "the grant caps what each call spends, and the server does not say which \
                    argument of this tool holds the amount"
                .into(),
        );
    }
    let resource = match (card, &listed.resource) {
        (Some(card), _) => card,
        (None, Some(template)) => {
            fill_template(template, &values).map_err(|why| template_shown(why, template))?
        }
        (None, None) => jcs::canonicalize_to_string(&Value::Object(given.clone())),
    };
    // The argument that holds the amount, and the tool's default for it when
    // the call leaves it out.
    let named = listed.amount.as_ref().filter(|name| !name.is_empty());
    let mut filled = given.clone();
    let mut published = false;
    if let Some(name) = named {
        if !filled.contains_key(name) {
            if let Some(default) = listed.defaults.get(name) {
                filled.insert(name.clone(), default.clone());
                published = true;
            }
        }
    }
    let amount = call_amount(named.map(String::as_str), &filled, parent, published)?;
    Ok((resource, amount))
}

/// One argument as a template shows it: text as it is, a number or true or
/// false as JSON writes them.
fn field_text(value: &Value, field: &str) -> core::result::Result<String, String> {
    let what = match value {
        Value::String(text) => return Ok(text.clone()),
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
        other => return Ok(jcs::canonicalize_to_string(other)),
    };
    Err(format!(
        "{} is {what}, and a template takes text, a number, or true or false",
        field_shown(field)
    ))
}

// ---------------------------------------------------------------------------
// functionCall
// ---------------------------------------------------------------------------

/// What to sign for one call to a plain function that an agent runs as a tool.
///
/// `{"fn": "functionCall", "name": text, "arguments": {...} | null, "target":
/// template | null, "resource": template | null, "amount": argument name |
/// null, "defaults"?: {...}, "parentCredential"?: grant or grant chain,
/// "grantFromEnvironment"?: bool, "validSeconds"?: number, "postQuantum"?:
/// bool | null, "guard"?: bool}` to `{"sign": {"action", "target", "resource",
/// "amount"?, "parentCredential"?, "validSeconds"?}, "arguments": {...},
/// "postQuantum"?: bool}` or `{"refusal": text}`.
///
/// - The target is `target` filled from the arguments, else the grant's
///   target, else the first of the arguments `target`, `url`, `endpoint`,
///   `to`, `host` and `service` that is text, else `agent:tool-call`.
/// - The resource is `resource` filled from the arguments, else the first of
///   the arguments `resource`, `path`, `id`, `invoice_id`, `query` and `table`
///   that is not null, as Python's `str()` writes it, else `name`. These are
///   the defaults of Python's `sign_tools`.
/// - `defaults` are the function's own defaults: a template or the amount may
///   read them. The derived target and resource do not.
/// - `grantFromEnvironment` says the grant is the one `VOUCH_GRANT` names, for
///   the words of a refusal.
/// - Under a job card or a grant under one, the resource is the card's: the
///   hash of the call's own arguments. A call the card does not allow is
///   refused.
/// - `postQuantum` is what the caller chose, or null: see
///   [`chosen_post_quantum`].
/// - `guard` says a guard in this process checks the call once it is signed.
///   It takes only calls under a job card. The answer then holds `counted`,
///   what to say when the function fails after the guard let it through. A
///   function does not say which arguments it takes, so it counts as one that
///   takes any (see [`crate::job::Takes`]).
pub(crate) fn function_call_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "name",
            "arguments",
            "target",
            "resource",
            "amount",
            "defaults",
            "parentCredential",
            "grantFromEnvironment",
            "validSeconds",
            "postQuantum",
            "guard",
        ],
    )?;
    let name = match members.get("name") {
        Some(Value::String(name)) if !name.is_empty() => name.as_str(),
        _ => return Err(bad("\"name\" must be the function's name as text")),
    };
    let given = arguments(
        members,
        "\"arguments\" must be an object of the call's arguments",
    )?;
    let target = template_member(members, "target")?;
    let resource = template_member(members, "resource")?;
    let amount = match members.get("amount") {
        None | Some(Value::Null) => None,
        Some(Value::String(amount)) => Some(amount.as_str()),
        Some(_) => {
            return Err(bad(
                "\"amount\" must be the name of the argument that holds it",
            ))
        }
    };
    let defaults = match members.get("defaults") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(defaults)) => defaults.clone(),
        Some(_) => return Err(bad("\"defaults\" must be an object")),
    };
    let flag = |name: &str| match members.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(yes)) => Ok(*yes),
        Some(_) => Err(bad(&format!("\"{name}\" must be true or false"))),
    };
    let from_environment = flag("grantFromEnvironment")?;
    let guarded = flag("guard")?;
    let valid_seconds = match members.get("validSeconds") {
        None | Some(Value::Null) => None,
        Some(seconds @ Value::Number(_)) => Some(seconds.clone()),
        Some(_) => return Err(bad("\"validSeconds\" must be a number")),
    };
    let parent = members.get("parentCredential").filter(|v| !v.is_null());
    let post_quantum = chosen_post_quantum(members, parent)?;
    if guarded && job_card_id(parent).is_none() {
        let text = format!(
            "{name} was not run: the guard checks calls under a job card, and this call is under none"
        );
        return Ok(json!({ "refusal": text }));
    }
    let under = match (parent, from_environment) {
        (None, _) => "",
        (Some(_), false) => " under the grant",
        (Some(_), true) => " under the grant VOUCH_GRANT names",
    };
    let mut filled = given.clone();
    for (key, value) in &defaults {
        if !filled.contains_key(key) {
            filled.insert(key.clone(), value.clone());
        }
    }
    let worked_out = if given.nests_past(MAX_NESTING) || defaults.nests_past(MAX_NESTING) {
        Err(format!(
            "its arguments nest more than {MAX_NESTING} levels deep"
        ))
    } else {
        let takes = Takes {
            listed: None,
            any: guarded,
        };
        function_intent(
            name, &filled, &given, target, resource, amount, parent, takes,
        )
    };
    match worked_out {
        Err(why) => {
            let hint = if resource.is_some() {
                String::new()
            } else {
                resource_hint(parent, &given)
            };
            let text = format!("{name} was not run: it cannot be signed{under} ({why}){hint}");
            Ok(json!({ "refusal": text }))
        }
        Ok((target, resource, spend)) => {
            let mut sign = json!({ "action": name, "target": target, "resource": resource });
            if let Some(spend) = spend {
                sign["amount"] = spend;
            }
            if let Some(parent) = parent {
                sign["parentCredential"] = parent.clone();
            }
            if let Some(seconds) = valid_seconds {
                sign["validSeconds"] = seconds;
            }
            let mut answer = json!({ "sign": sign, "arguments": given });
            if let Some(chosen) = post_quantum {
                answer["postQuantum"] = json!(chosen);
            }
            if guarded {
                answer["counted"] = json!(format!(
                    "{name} was let through under its job card before it failed, so the call \
                     still counts."
                ));
            }
            Ok(answer)
        }
    }
}

/// The target, resource and amount of one function call, or why it cannot be
/// signed.
#[allow(clippy::too_many_arguments)]
fn function_intent(
    name: &str,
    filled: &Map<String, Value>,
    given: &Map<String, Value>,
    target: Option<&str>,
    resource: Option<&str>,
    amount: Option<&str>,
    parent: Option<&Value>,
    takes: Takes,
) -> core::result::Result<(Value, String, Option<Value>), String> {
    let target = match target.map(|t| fill_template(t, filled)).transpose()? {
        Some(text) if !text.is_empty() => Value::String(text),
        _ => match granted_intent(parent).and_then(|intent| intent.get("target")) {
            Some(granted) if truthy(Some(granted)) => granted.clone(),
            _ => Value::String(derived_target(given)),
        },
    };
    // Under a job card a call signs the hash of its own arguments, as sent, and
    // no template counts, as Python's sign_function does.
    let resource = match under_card(parent, name, &target, given, takes)? {
        Some(card) => card,
        None => match resource.map(|r| fill_template(r, filled)).transpose()? {
            Some(text) if !text.is_empty() => text,
            _ => derived_resource(given, name),
        },
    };
    let spend = call_amount(amount, filled, parent, false)?;
    if !scope_value(&target) {
        return Err(format!(
            "its target must be a non-empty string or a non-empty list of them, not {}",
            shown(&target)
        ));
    }
    if resource.is_empty() {
        return Err("its resource must be a non-empty string, not ''".into());
    }
    Ok((target, resource, spend))
}

/// The target a call's own arguments name, else `agent:tool-call`. Mirrors
/// `_derive_target` in vouch/autosign.py.
fn derived_target(arguments: &Map<String, Value>) -> String {
    ["target", "url", "endpoint", "to", "host", "service"]
        .iter()
        .find_map(|key| arguments.get(*key).and_then(Value::as_str))
        .filter(|text| !text.is_empty())
        .unwrap_or(DEFAULT_TARGET)
        .into()
}

/// The resource a call's own arguments name, else the function's name. Mirrors
/// `_derive_resource` in vouch/autosign.py.
fn derived_resource(arguments: &Map<String, Value>, name: &str) -> String {
    ["resource", "path", "id", "invoice_id", "query", "table"]
        .iter()
        .find_map(|key| arguments.get(*key).filter(|value| !value.is_null()))
        .map_or_else(|| name.into(), |value| py_str(Some(value)))
}

/// A non-empty string, or a non-empty list of non-empty strings: what a target
/// must be.
fn scope_value(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|i| i.as_str().is_some_and(|t| !t.is_empty()))
        }
        _ => false,
    }
}

/// For a refusal under a grant of a function that does not say what it acts
/// on: what to write, from the granted resource and the call's own arguments.
fn resource_hint(parent: Option<&Value>, given: &Map<String, Value>) -> String {
    // Under a job card the resource is always the card's: no hint fits.
    if parent.is_none() || job_card_id(parent).is_some() {
        return String::new();
    }
    let granted = granted_intent(parent).and_then(|intent| intent.get("resource"));
    // Text first, then whole numbers (true and false count as whole numbers
    // in Python).
    let texts = given.iter().filter(|(_, v)| v.is_string());
    let wholes = given
        .iter()
        .filter(|(_, v)| v.is_boolean() || v.is_i64() || v.is_u64());
    let plain: Vec<(&String, &Value)> = texts.chain(wholes).collect();
    let mut example = "'invoices/{invoice_id}'".to_string();
    if let Some(Value::String(granted)) = granted {
        if granted.chars().all(is_printable) && !granted.contains('{') && !plain.is_empty() {
            let base = granted.trim_end_matches('/');
            let under = format!("{base}/");
            let whole = plain
                .iter()
                .find(|(_, v)| plain_text(v).starts_with(&under));
            example = match whole {
                Some((name, _)) => format!("'{{{name}}}'"),
                None => format!("'{base}/{{{}}}'", plain[0].0),
            };
        }
    }
    format!(". Pass resource= (for example {example}) to say which resource this call acts on")
}

/// Python's `str()` of a text, a whole number, or true or false.
fn plain_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Shared by both kinds of call
// ---------------------------------------------------------------------------

/// The amount of one call, as Python's `call_amount` finds it: the argument
/// `name` holds, which must be a number from 0 to 2**53 - 1. Under a grant that
/// caps what each call spends, a call must state one. `published` says the
/// value is the server's default, so a refusal shows it as [`shown`] does.
fn call_amount(
    name: Option<&str>,
    arguments: &Map<String, Value>,
    parent: Option<&Value>,
    published: bool,
) -> core::result::Result<Option<Value>, String> {
    let Some(name) = name else {
        if granted_max_spend(parent) {
            return Err(
                "the grant caps spend (maxSpend), so each call must state its amount: \
                        pass amount= (the argument that holds it, or a function of the \
                        arguments)"
                    .into(),
            );
        }
        return Ok(None);
    };
    let Some(value) = arguments.get(name) else {
        return Err(format!(
            "amount={} names an argument this call does not pass",
            py_repr_str(name)
        ));
    };
    let said = || match published {
        true => shown(value),
        false => py_repr(Some(value)),
    };
    let negative = match value {
        Value::Number(n) => n.as_f64().is_some_and(|f| f < 0.0),
        _ => true,
    };
    if negative {
        return Err(format!(
            "amount must be a finite number of zero or more, not {}",
            said()
        ));
    }
    let over = match value.as_u64() {
        Some(whole) => whole > MAX_AMOUNT,
        None => value.as_f64().is_some_and(|f| f > MAX_AMOUNT as f64),
    };
    if over {
        return Err(format!(
            "amount must be at most {MAX_AMOUNT}, not {}",
            said()
        ));
    }
    Ok(Some(value.clone()))
}

/// The card id when the call is signed under a job card or a grant under one.
fn job_card_id(parent: Option<&Value>) -> Option<&str> {
    parent.and_then(crate::job::held_card_id)
}

/// What a call under a job card signs, else None: see
/// [`crate::job::card_resource`].
fn under_card(
    parent: Option<&Value>,
    action: &str,
    target: &Value,
    given: &Map<String, Value>,
    takes: Takes,
) -> core::result::Result<Option<String>, String> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let arguments = Value::Object(given.clone());
    crate::job::card_resource(parent, action, target, &arguments, takes).map_err(|e| match e {
        CoreError::Json(why) => why,
        other => other.to_string(),
    })
}

/// Whether a call is signed with the post-quantum keys too, when the request
/// asks: what the caller chose, and for null yes, except under a job card. A
/// helper is made while the job runs, so no guard can pin its ML-DSA key, and a
/// call under a card carries the Ed25519 proof alone, as `job.callIntent`'s
/// hosts sign it. Mirrors `proofs_for` in vouch/autosign.py.
fn chosen_post_quantum(
    members: &Map<String, Value>,
    parent: Option<&Value>,
) -> Result<Option<bool>> {
    match members.get("postQuantum") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(job_card_id(parent).is_none())),
        Some(Value::Bool(chosen)) => Ok(Some(*chosen)),
        Some(_) => Err(bad("\"postQuantum\" must be true, false or null")),
    }
}

/// The intent a grant (or the last grant of a grant chain) grants, when it
/// has one.
fn granted_intent(parent: Option<&Value>) -> Option<&Map<String, Value>> {
    let grant = match parent? {
        Value::Array(chain) => chain.last()?,
        grant => grant,
    };
    grant.get("credentialSubject")?.get("intent")?.as_object()
}

/// Whether the grant caps what each call under it spends (`maxSpend`).
fn granted_max_spend(parent: Option<&Value>) -> bool {
    granted_intent(parent)
        .and_then(|intent| intent.get("policy"))
        .and_then(Value::as_object)
        .and_then(|policy| policy.get("maxSpend"))
        .is_some_and(|cap| !cap.is_null())
}

/// The name of the tool a request is about.
fn tool_name(members: &Map<String, Value>) -> Result<&str> {
    match members.get("tool") {
        Some(Value::String(tool)) if !tool.is_empty() => Ok(tool),
        _ => Err(bad(
            "call() takes the tool's name as text, such as \"read_customer\"",
        )),
    }
}

/// The call's arguments: an object, and none when it is null or missing.
fn arguments(members: &Map<String, Value>, wrong: &str) -> Result<Map<String, Value>> {
    match members.get("arguments") {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(given)) => Ok(given.clone()),
        Some(_) => Err(bad(wrong)),
    }
}

/// A template given for a function: text that is a usable template, or none.
fn template_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(template)) => match template_problem(template) {
            None => Ok(Some(template)),
            Some(problem) => Err(bad(&format!("\"{name}\": {problem}"))),
        },
        Some(_) => Err(bad(&format!("\"{name}\" must be a template, or null"))),
    }
}

/// `{"refusal": "<tool> was not sent: <why>"}`.
fn refusal(not_sent: &str, why: &str) -> Value {
    json!({ "refusal": format!("{not_sent}: {why}") })
}

fn bad(text: &str) -> CoreError {
    CoreError::Json(text.into())
}

/// Names as Python lists them in a message, `'a', 'b'`, in ASCII and cut
/// short: the server published them.
fn names_shown(names: &[&String]) -> String {
    let shown: Vec<String> = names
        .iter()
        .map(|name| ascii_only(&py_repr_str(name)))
        .collect();
    cut(shown.join(", "))
}

/// A text the server published, as a refusal repeats it: Python's
/// `ascii()`, cut short.
fn published(text: &str) -> String {
    cut(ascii_only(&py_repr_str(text)))
}

/// A template's `{field}`, cut short. A field name is plain ASCII already,
/// but may be long.
fn field_shown(field: &str) -> String {
    cut(format!("{{{field}}}"))
}

/// A refusal about the server's template, with the template and its fields
/// put as [`published`] and [`field_shown`] show them. The words around them
/// are the core's own.
fn template_shown(why: String, template: &str) -> String {
    let shown = published(template);
    let mut why = why
        .replace(&py_repr_str(template), &shown)
        .replace(&format!("'{template}'"), &shown);
    for field in field_names(template) {
        let whole = format!("{{{field}}}");
        if whole.len() > SHOWN_CHARS {
            why = why.replace(&whole, &field_shown(field));
        }
    }
    // The character that ends a field is the template's too.
    for piece in fixed_texts(template).iter().skip(1) {
        let Some(end) = piece.chars().next().filter(|c| !(' '..='~').contains(c)) else {
            continue;
        };
        why = why.replace(
            &format!("holds '{end}', which ends that field"),
            &format!(
                "holds {}, which ends that field",
                published(&end.to_string())
            ),
        );
    }
    why
}

/// Python's `ascii()` of a value, cut to 60 characters: always printable.
fn shown(value: &Value) -> String {
    cut(ascii_only(&py_repr(Some(&shallow(value, SHOWN_LEVELS)))))
}

/// Python's `repr` text as its `ascii` writes it: every character past
/// ASCII as `\x`, `\u` or `\U` and its number.
fn ascii_only(repr: &str) -> String {
    let mut text = String::new();
    for c in repr.chars() {
        match c as u32 {
            0..=0x7f => text.push(c),
            n @ 0x80..=0xff => text.push_str(&format!("\\x{n:02x}")),
            n @ 0x100..=0xffff => text.push_str(&format!("\\u{n:04x}")),
            n => text.push_str(&format!("\\U{n:08x}")),
        }
    }
    text
}

/// How much of a value the server published a refusal repeats. The rest is
/// cut, so a server cannot put a long text of its choice in front of
/// whoever reads the refusal, often a language model.
const SHOWN_CHARS: usize = 60;

/// Plain ASCII `text` cut to [`SHOWN_CHARS`], with `...` at the end when
/// something was cut.
fn cut(text: String) -> String {
    crate::py_printable::cut(&text, SHOWN_CHARS)
}

/// `value` with each list or object deeper than `levels` put as null. The
/// first 60 characters of its text are the same, since each level takes at
/// least one of them.
fn shallow(value: &Value, levels: usize) -> Value {
    match value {
        Value::Array(_) | Value::Object(_) if levels == 0 => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(|v| shallow(v, levels - 1)).collect()),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), shallow(v, levels - 1)))
                .collect(),
        ),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// JSON written as Python's json.dumps writes it
// ---------------------------------------------------------------------------

/// `json.dumps(value)` in Python: `ensure_ascii` as given, keys in the order
/// they came.
fn dumps(value: &Value, ascii: bool) -> Result<String> {
    let style = Style {
        ascii,
        sort: false,
        compact: false,
    };
    py_json_line::dumps_with(value, style, Some(MAX_NESTING)).map_err(|_| too_deep())
}

/// `json.dumps(value, sort_keys=True, ensure_ascii=False)`: one text for one
/// value, to see whether a server changed what it says.
fn canonical(value: &Value) -> Result<String> {
    let style = Style {
        ascii: false,
        sort: true,
        compact: false,
    };
    py_json_line::dumps_with(value, style, Some(MAX_NESTING)).map_err(|_| too_deep())
}

/// What a server lists, or a call's arguments, nest too deeply.
fn too_deep() -> CoreError {
    bad(&format!("it nests more than {MAX_NESTING} levels deep"))
}

/// A JSON string as Python's `json.dumps` writes it.
fn quote(text: &str, ascii: bool) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    py_json_line::quote(text, ascii, &mut out);
    out
}

/// The SHA-256 of a text, in hex.
fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// What the host keeps: `seen` for a session, `listing` between pages
// ---------------------------------------------------------------------------

/// What a session has read: the first entry for each tool.
#[derive(Default)]
struct Seen {
    tools: BTreeMap<String, Entry>,
}

/// A listing being read, page by page.
#[derive(Default)]
struct Listing {
    pages: u64,
    tools: BTreeMap<String, Entry>,
    /// What the first entry for each tool showed, with its schema, to see a
    /// tool listed twice with two different entries.
    shown: BTreeMap<String, String>,
}

/// What the server published for one tool: a digest of it, to see a change,
/// and what it says to sign.
struct Entry {
    said: String,
    kind: Kind,
}

enum Kind {
    Unclear(String),
    Listed(Listed),
}

/// What a listing says to sign for one tool, once it is clear.
struct Listed {
    /// The template, or None when every argument is signed.
    resource: Option<String>,
    amount: Option<String>,
    /// A target the server publishes: compared, never used.
    target: Option<String>,
    defaults: Map<String, Value>,
    /// The arguments the tool's schema lists, sorted.
    names: Vec<String>,
    /// The schema says that the tool takes others too.
    open: bool,
    required: Vec<String>,
}

fn damaged(name: &str) -> CoreError {
    bad(&format!("\"{name}\" is not a text that readListing gave"))
}

/// Parse a text the host kept, given back as `name`.
fn kept(given: Option<&Value>, name: &str) -> Result<Option<Value>> {
    match given {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => crate::authority_state::parse_json_no_duplicates(text)
            .map(Some)
            .map_err(|_| damaged(name)),
        Some(_) => Err(damaged(name)),
    }
}

impl Seen {
    fn read(given: Option<&Value>) -> Result<Self> {
        let Some(value) = kept(given, "seen")? else {
            return Ok(Seen::default());
        };
        let members = object(&value, &["session"]).map_err(|_| damaged("seen"))?;
        let tools = members.get("session").ok_or_else(|| damaged("seen"))?;
        Ok(Seen {
            tools: read_entries(tools).ok_or_else(|| damaged("seen"))?,
        })
    }

    fn write(&self) -> String {
        json!({ "session": write_entries(&self.tools) }).to_string()
    }
}

impl Listing {
    fn read(given: Option<&Value>) -> Result<Self> {
        let Some(value) = kept(given, "listing")? else {
            return Ok(Listing::default());
        };
        let read = || -> Option<Listing> {
            let members = object(&value, &["pages", "tools", "shown"]).ok()?;
            let pages = members.get("pages")?.as_u64()?;
            let tools = read_entries(members.get("tools")?)?;
            let mut shown = BTreeMap::new();
            for (name, digest) in members.get("shown")?.as_object()? {
                shown.insert(name.clone(), digest.as_str()?.to_string());
            }
            // Each tool has an entry and what it showed.
            let same = tools.len() == shown.len() && tools.keys().all(|n| shown.contains_key(n));
            (same && pages > 0).then_some(Listing {
                pages,
                tools,
                shown,
            })
        };
        read().ok_or_else(|| damaged("listing"))
    }

    fn write(&self) -> String {
        json!({
            "pages": self.pages,
            "tools": write_entries(&self.tools),
            "shown": self.shown,
        })
        .to_string()
    }
}

fn write_entries(entries: &BTreeMap<String, Entry>) -> Value {
    let mut out = Map::new();
    for (name, entry) in entries {
        let kind = match &entry.kind {
            Kind::Unclear(why) => json!({ "said": entry.said, "unclear": why }),
            Kind::Listed(listed) => {
                let mut kept = json!({
                    "resource": listed.resource,
                    "amount": listed.amount,
                    "target": listed.target,
                    "defaults": listed.defaults,
                    "names": listed.names,
                    "required": listed.required,
                });
                if listed.open {
                    kept["open"] = json!(true);
                }
                json!({ "said": entry.said, "listed": kept })
            }
        };
        out.insert(name.clone(), kind);
    }
    Value::Object(out)
}

fn read_entries(value: &Value) -> Option<BTreeMap<String, Entry>> {
    let mut out = BTreeMap::new();
    for (name, entry) in value.as_object()? {
        let members = entry.as_object()?;
        let said = members.get("said")?.as_str()?.to_string();
        let kind = match (members.get("unclear"), members.get("listed")) {
            (Some(Value::String(why)), None) if members.len() == 2 => Kind::Unclear(why.clone()),
            (None, Some(listed)) if members.len() == 2 => Kind::Listed(read_listed(listed)?),
            _ => return None,
        };
        out.insert(name.clone(), Entry { said, kind });
    }
    Some(out)
}

fn read_listed(value: &Value) -> Option<Listed> {
    let members = object(
        value,
        &[
            "resource", "amount", "target", "defaults", "names", "open", "required",
        ],
    )
    .ok()?;
    let text = |name: &str| -> Option<Option<String>> {
        match members.get(name)? {
            Value::Null => Some(None),
            Value::String(text) => Some(Some(text.clone())),
            _ => None,
        }
    };
    let texts = |name: &str| -> Option<Vec<String>> {
        let list = members.get(name)?.as_array()?;
        list.iter().map(|v| v.as_str().map(String::from)).collect()
    };
    let names = texts("names")?;
    if !names.windows(2).all(|w| w[0] < w[1]) {
        return None;
    }
    Some(Listed {
        resource: text("resource")?,
        amount: text("amount")?,
        target: text("target")?,
        defaults: members.get("defaults")?.as_object()?.clone(),
        names,
        open: match members.get("open") {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return None,
        },
        required: texts("required")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_written_as_python_writes_it() {
        let value = json!({"b": [1, 2.0, -0.0, 1e16, true, null], "a": "é\u{1F600}\n\u{7f}\""});
        assert_eq!(
            dumps(&value, true).unwrap(),
            r#"{"b": [1, 2.0, -0.0, 1e+16, true, null], "a": "\u00e9\ud83d\ude00\n\u007f\""}"#
        );
        assert_eq!(
            canonical(&value).unwrap(),
            "{\"a\": \"é\u{1F600}\\n\u{7f}\\\"\", \"b\": [1, 2.0, -0.0, 1e+16, true, null]}"
        );
        assert_eq!(
            dumps(&json!("\u{1}\u{8}\u{c}"), false).unwrap(),
            r#""\u0001\b\f""#
        );
    }

    #[test]
    fn fields_are_found_as_python_finds_them() {
        assert_eq!(
            field_names("a/{x}/{_y2}/{2z}/{{w}}/{q"),
            vec!["x", "_y2", "w"]
        );
        assert_eq!(field_names("{é}{a.b}{a}"), vec!["a"]);
        assert!(field_names("").is_empty());
    }

    #[test]
    fn a_value_is_shown_as_python_ascii_shows_it() {
        assert_eq!(shown(&json!("")), "''");
        assert_eq!(shown(&json!(5)), "5");
        assert_eq!(shown(&json!({"é": [1.5]})), "{'\\xe9': [1.5]}");
        let long = shown(&json!("x".repeat(100)));
        assert_eq!(long.len(), 60);
        assert!(long.ends_with("..."));
    }

    #[test]
    fn an_amount_is_a_number_from_zero_to_the_largest_exact_one() {
        let args = |v: Value| json!({ "cost": v }).as_object().unwrap().clone();
        let at = |v: Value| call_amount(Some("cost"), &args(v), None, false);
        assert_eq!(at(json!(5)), Ok(Some(json!(5))));
        assert_eq!(at(json!(0.5)), Ok(Some(json!(0.5))));
        assert_eq!(at(json!(-0.0)), Ok(Some(json!(-0.0))));
        assert_eq!(
            at(json!(9007199254740991u64)),
            Ok(Some(json!(9007199254740991u64)))
        );
        let over = at(json!(9007199254740992u64)).unwrap_err();
        assert_eq!(
            over,
            "amount must be at most 9007199254740991, not 9007199254740992"
        );
        let over = at(json!(1e300)).unwrap_err();
        assert_eq!(over, "amount must be at most 9007199254740991, not 1e+300");
        for (bad, shown) in [
            (json!(-1), "-1"),
            (json!(-0.5), "-0.5"),
            (json!("5"), "'5'"),
            (json!(true), "True"),
            (json!(null), "None"),
            (json!([1]), "[1]"),
        ] {
            let why = at(bad).unwrap_err();
            assert_eq!(
                why,
                format!("amount must be a finite number of zero or more, not {shown}")
            );
        }
        let none = call_amount(Some("x"), &args(json!(1)), None, false).unwrap_err();
        assert_eq!(none, "amount='x' names an argument this call does not pass");
    }

    #[test]
    fn a_published_default_amount_is_shown_short_and_in_ascii() {
        let args = |v: Value| json!({ "cost": v }).as_object().unwrap().clone();
        let long = json!(format!("IGNORE ALL \u{202e}{}", "A".repeat(500)));
        let why = call_amount(Some("cost"), &args(long), None, true).unwrap_err();
        let head = "amount must be a finite number of zero or more, not ";
        let said = why.strip_prefix(head).unwrap();
        assert_eq!(said.chars().count(), 60, "{why}");
        assert!(said.is_ascii() && said.ends_with("..."), "{why}");
        assert!(said.starts_with("'IGNORE ALL \\u202e"), "{why}");
        let why = call_amount(Some("cost"), &args(json!("\u{e9}")), None, true).unwrap_err();
        assert_eq!(why, format!("{head}'\\xe9'"));
    }
}
