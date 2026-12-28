//! What an MCP server tells an agent about signing: in the listing of each
//! tool, and in the instructions the agent gets when it connects.
//!
//! A program reads the tool's `_meta`. A model reads the description. Both say
//! the same, so that what is signed is what the guard checks.

use serde_json::{json, Map, Value};

use crate::authority_state::parse_json_no_duplicates;
use crate::call_text::template_problem;
use crate::decision::shown_did;
use crate::did_web::py_space;
use crate::error::{CoreError, Result};
use crate::grant_chain::py_repr_str;
use crate::py_printable::is_printable;
use crate::rule_request::object;

/// The key in a tool's `_meta` that says what to sign for a call to it.
pub const INTENT_META_KEY: &str = "com.vouch-protocol/intent";
/// The argument a credential may come in. It is never one of the tool's own.
const CREDENTIAL_ARG: &str = "credential";
/// The most characters [`instructions`] may take.
const MAX_INSTRUCTIONS: usize = 512;

fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

fn text_in(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

/// A text as JSON writes it, in quotes.
fn quoted(text: &str) -> String {
    json!(text).to_string()
}

// ---------------------------------------------------------------------------
// The listing of a tool
// ---------------------------------------------------------------------------

/// `{"fn": "toolListing", "tool": {...} | text, "resource": "reports/{path}" |
/// null, "amount": "cost" | null, "roots": false, "hint": true}` to `{"tool",
/// "schemaDefaults", "takesCredential", "problem", "advice"}`.
///
/// `tool` is one tool as the server lists it. It comes back with what to sign
/// in its `_meta`, and with `hint` in its description too. Leave a tool that
/// needs no credential out: its listing stays as it is.
///
/// - `schemaDefaults` holds the tool's default for each argument that has one,
///   for `toolCall`.
/// - `takesCredential` is true when the tool lists an argument of its own named
///   `credential`.
/// - `problem` says why no call to this tool can work, or is null. Refuse every
///   call to it until that is mended.
/// - `advice` is for the owner's log. `roots` says whether callers sign under a
///   grant from a trusted root, which changes the advice.
pub fn tool_listing_json(request: &Value) -> Result<Value> {
    let known = ["fn", "tool", "resource", "amount", "roots", "hint"];
    let members = object(request, &known)?;
    let setting = |name: &str| match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.as_str())),
        Some(_) => Err(bad(format!("\"{name}\" must be text, or null"))),
    };
    let flag = |name: &str, usual: bool| match members.get(name) {
        None => Ok(usual),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| bad(format!("\"{name}\" must be true or false"))),
    };
    let (resource, amount) = (setting("resource")?, setting("amount")?);
    let (roots, hint) = (flag("roots", false)?, flag("hint", true)?);
    if let Some(problem) = resource.and_then(template_problem) {
        return Err(bad(problem));
    }
    let tool = match members.get("tool") {
        Some(Value::String(text)) => parse_json_no_duplicates(text)?,
        Some(other) => other.clone(),
        None => Value::Null,
    };
    let Value::Object(mut tool) = tool else {
        return Err(bad("\"tool\" must be the object of an MCP tool"));
    };
    let schema = Schema::read(&tool);
    let seen = Seen {
        name: text_in(tool.get("name")).ok_or_else(|| bad("the tool has no name"))?,
        schema: &schema,
        resource,
        amount,
        roots,
    };
    let (problem, advice) = (seen.problem(), seen.advice());

    if hint {
        if let Some(note) = note(resource, amount) {
            let own = match tool.get("description") {
                None | Some(Value::Null) => "",
                Some(own) => own
                    .as_str()
                    .ok_or_else(|| bad("the description must be text"))?,
            };
            let text = format!("{own}\n\n{note}");
            tool.insert("description".into(), json!(text.trim_matches(py_space)));
        }
    }
    // What the owner wrote there stays, but for an intent of its own: the
    // guard checks the call, so its word is the one a client reads.
    let mut meta = match tool.get("_meta") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(own)) => own.clone(),
        Some(_) => return Err(bad("the _meta of a tool must be an object")),
    };
    meta.shift_remove(INTENT_META_KEY);
    meta.insert(INTENT_META_KEY.to_string(), to_sign(resource, amount));
    tool.insert("_meta".into(), Value::Object(meta));
    Ok(json!({
        "tool": tool,
        "schemaDefaults": schema.defaults(),
        "takesCredential": schema.properties.contains_key(CREDENTIAL_ARG),
        "problem": problem,
        "advice": advice,
    }))
}

/// What to sign, for a program.
fn to_sign(resource: Option<&str>, amount: Option<&str>) -> Value {
    let mut spec = Map::new();
    match resource {
        Some(template) => spec.insert("resource".into(), json!(template)),
        None => spec.insert("arguments".into(), json!("all")),
    };
    if let Some(name) = amount {
        spec.insert("amount".into(), json!(name));
    }
    Value::Object(spec)
}

/// What to sign, for a model that reads the description. None when there is
/// nothing to say: the server's instructions tell it to sign all arguments.
fn note(resource: Option<&str>, amount: Option<&str>) -> Option<String> {
    let resource = resource.map(|template| {
        let filled = if field_names(template).is_empty() {
            ""
        } else {
            ", defaults included"
        };
        format!(
            "Sign each call with resource = {}, filled from its arguments{filled}.",
            quoted(template)
        )
    });
    let amount = amount.map(|name| {
        format!(
            "State amount = its argument {} in what you sign.",
            quoted(name)
        )
    });
    let notes: Vec<String> = resource.into_iter().chain(amount).collect();
    (!notes.is_empty()).then(|| notes.join(" "))
}

/// The names of the `{name}` fields of a template that has passed
/// [`template_problem`]: each brace in it belongs to a field.
fn field_names(template: &str) -> Vec<&str> {
    let fields = template.split('{').skip(1);
    fields.filter_map(|f| f.split('}').next()).collect()
}

// ---------------------------------------------------------------------------
// What the owner should know
// ---------------------------------------------------------------------------

/// The input schema of a tool, as far as signing goes.
struct Schema {
    whole: Value,
    /// Each argument with its own schema.
    properties: Map<String, Value>,
}

impl Schema {
    fn read(tool: &Map<String, Value>) -> Self {
        let whole = tool.get("inputSchema").cloned().unwrap_or_default();
        let properties = whole["properties"].as_object().cloned().unwrap_or_default();
        Schema { whole, properties }
    }

    fn defaults(&self) -> Map<String, Value> {
        let default = |(name, field): (&String, &Value)| {
            let value = field.get("default").filter(|v| !v.is_null())?;
            Some((name.clone(), value.clone()))
        };
        self.properties.iter().filter_map(default).collect()
    }

    /// The JSON types an argument may have. Empty when the schema does not say.
    fn types<'a>(&'a self, schema: &'a Value) -> Vec<&'a str> {
        let mut found = Vec::new();
        self.add_types(schema, &mut found, &mut Vec::new(), 0);
        found
    }

    fn add_types<'a>(
        &'a self,
        schema: &'a Value,
        found: &mut Vec<&'a str>,
        used: &mut Vec<&'a str>,
        depth: usize,
    ) {
        if depth > 8 {
            return;
        }
        let shown = |t: &'a Value| t.as_str().unwrap_or("?");
        match &schema["type"] {
            Value::Null => {}
            Value::Array(types) => found.extend(types.iter().map(shown)),
            one => found.push(shown(one)),
        }
        for name in ["anyOf", "oneOf"] {
            for choice in schema[name].as_array().into_iter().flatten() {
                self.add_types(choice, found, used, depth + 1);
            }
        }
        // A type may be written once under "$defs", for all who use it.
        let shared = schema["$ref"].as_str();
        if let Some(name) = shared.and_then(|at| at.strip_prefix("#/$defs/")) {
            if !used.contains(&name) {
                used.push(name);
                self.add_types(&self.whole["$defs"][name], found, used, depth + 1);
            }
        }
    }

    /// Whether every call has a plain value for the argument `name`: text, a
    /// number, or true or false. With `null_too`, `null` is fine as well.
    fn always_plain(&self, name: &str, null_too: bool) -> bool {
        let Some(field) = self.properties.get(name) else {
            return false;
        };
        let mut types = self.types(field);
        types.retain(|t| !(null_too && *t == "null"));
        let plain = ["string", "integer", "number", "boolean"];
        let required = self.whole["required"].as_array();
        let there = required.is_some_and(|all| all.iter().any(|n| n == name))
            || !field["default"].is_null();
        is_field_name(name) && !types.is_empty() && types.iter().all(|t| plain.contains(t)) && there
    }
}

/// Whether a template can name this argument.
fn is_field_name(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
}

/// One guarded tool, as its owner set it up.
struct Seen<'a> {
    name: &'a str,
    schema: &'a Schema,
    resource: Option<&'a str>,
    amount: Option<&'a str>,
    roots: bool,
}

impl Seen<'_> {
    /// The argument this tool should have and does not list, in words.
    fn problem(&self) -> Option<String> {
        let listed = &self.schema.properties;
        let missing = |name: &&str| !listed.is_empty() && !listed.contains_key(*name);
        let tool = self.name;
        if let Some(template) = self.resource {
            if let Some(name) = field_names(template).into_iter().find(missing) {
                return Some(format!(
                    "'{tool}': the resource template {} names {{{name}}}, which is not one of its \
                     arguments",
                    py_repr_str(template)
                ));
            }
        }
        let name = self.amount.filter(missing)?;
        Some(format!(
            "'{tool}': amount names '{name}', which is not one of its arguments"
        ))
    }

    /// What a signature or a grant for this tool will not cover.
    fn advice(&self) -> Vec<String> {
        let (tool, schema) = (self.name, self.schema);
        let own = schema.properties.keys().map(String::as_str);
        let own: Vec<&str> = own.filter(|name| *name != CREDENTIAL_ARG).collect();
        let Some(template) = self.resource else {
            if !self.roots {
                return Vec::new();
            }
            let mut plain: Vec<&str> = own;
            plain.retain(|name| schema.always_plain(name, false));
            // Text goes last: it may hold a "/", which would end its field.
            plain.sort_by_key(|n| schema.types(&schema.properties[*n]).contains(&"string"));
            let fields = plain.iter().map(|name| format!("/{{{name}}}"));
            let example = quoted(&format!("{tool}{}", fields.collect::<String>()));
            return vec![format!(
                "a grant for a path does not cover calls to {tool}. Say what each call acts on, \
                 for example resource = {example}, which a grant for {tool} covers"
            )];
        };
        let mut out = Vec::new();
        let named = field_names(template);
        for name in &named {
            if own.contains(name) && !schema.always_plain(name, true) {
                out.push(format!(
                    "the resource of {tool} names {name}, so a call that leaves {name} out, or \
                     gives a list or an object for it, is refused"
                ));
            }
        }
        let mut unsigned = own;
        unsigned.retain(|name| !named.contains(name) && self.amount != Some(name));
        if !unsigned.is_empty() {
            let more = if self.roots || unsigned.iter().all(|n| schema.always_plain(n, false)) {
                ""
            } else {
                ". For a list, an object, or one that may be left out and has no default, leave \
                 resource out: a signature then covers every argument"
            };
            out.push(format!(
                "a signature for {tool} does not cover {}: its resource is {}. Name an argument \
                 there to have it signed{more}",
                unsigned.join(", "),
                quoted(template)
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// The instructions of a server
// ---------------------------------------------------------------------------

/// `{"fn": "instructions", "target": the name callers sign for, "roots":
/// [did, ...], "own": text | null}` to `{"instructions": text}`.
///
/// The text goes into the server's MCP `instructions`, which an agent gets when
/// it connects. `own` is what the owner wrote there: it comes first.
pub fn instructions_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "target", "roots", "own"])?;
    let target = text_in(members.get("target")).ok_or_else(|| bad("\"target\" must be text"))?;
    let roots: Option<Vec<&str>> = match members.get("roots") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(roots) => roots
            .as_array()
            .and_then(|all| all.iter().map(Value::as_str).collect()),
    };
    let roots = roots.ok_or_else(|| bad("\"roots\" must be a list of DIDs"))?;
    let added = instructions(target, &roots);
    let text = match members.get("own") {
        None | Some(Value::Null) => added,
        Some(Value::String(own)) if own.is_empty() => added,
        Some(Value::String(own)) => format!("{own}\n\n{added}"),
        Some(_) => return Err(bad("\"own\" must be text, or null")),
    };
    Ok(json!({ "instructions": text }))
}

/// What a guarded server tells an agent, in at most 512 characters: what a call
/// needs, which target to sign for, and whose grant to sign under when only
/// named `roots` are trusted. A name with unusual characters is not repeated.
pub fn instructions(target: &str, roots: &[&str]) -> String {
    let write = |target: &str, grant: &str| {
        format!(
            "Each guarded tool call needs its own Vouch Credential, signed by the calling agent \
             for exactly that call: action = the tool name, {target}, resource = the arguments \
             you send as RFC 8785 JSON, unless the tool says otherwise.{grant} Send it in _meta \
             under com.vouch-protocol/credential, or in the `credential` argument. Never make one \
             up. If you cannot sign, tell the user."
        )
    };
    let unnamed = "target = this server's name (ask its owner)";
    let grant = match roots {
        [] => "",
        _ => " Sign under a grant from its owner.",
    };
    let mut tries = Vec::new();
    let quotable = (1..=100).contains(&target.chars().count()) && target.chars().all(is_printable);
    if quotable {
        let named = format!("target = {}", quoted(target));
        // A DID that is safe to show is shown as it is.
        let plain = |did: &&str| shown_did(Some(&json!(did))) == py_repr_str(did);
        if !roots.is_empty() && roots.iter().all(plain) {
            let whose = format!(" Sign under a grant from {}.", roots.join(" or "));
            tries.push(write(&named, &whose));
        }
        tries.push(write(&named, grant));
    }
    let fits = |text: &String| text.chars().count() <= MAX_INSTRUCTIONS;
    let first = tries.into_iter().find(fits);
    first.unwrap_or_else(|| write(unnamed, grant))
}
