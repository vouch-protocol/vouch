//! Signs a call to a tool from what the server publishes, and signs the calls
//! an agent's own functions make.
//!
//! [`AgentIdentity::call`] calls one tool on a guarded MCP server.
//! [`sign_tools`] wraps functions so that each call is signed before it runs.
//!
//! ```
//! use serde_json::{json, Value};
//! use vouch_core::sdk::calls::{sign_tools, SignToolsOptions, Tool};
//! use vouch_core::sdk::AgentIdentity;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let agent = AgentIdentity::create()?;
//! let read: Tool = Box::new(|args: &Value, _credential: &str| Ok(args["id"].clone()));
//! let tools = sign_tools(
//!     &agent,
//!     vec![("read_report", read)],
//!     SignToolsOptions { target: Some("reports-api"), ..Default::default() },
//! );
//! assert_eq!(tools["read_report"].run(&json!({"id": 3}))?, json!(3));
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Value};

use super::fetch::rule;
use super::{AgentIdentity, BoxError};
use crate::identity_store;

/// A call that was not sent, or a function that was not run, and why.
#[derive(Debug)]
pub enum CallError {
    /// Nothing was signed or sent. The text says why, and what to do.
    NotSent(String),
    /// Your session or your function failed.
    Failed(BoxError),
}

impl CallError {
    /// What to do next, or `None`.
    pub fn help(&self) -> Option<&'static str> {
        match self {
            CallError::NotSent(why) => crate::help::help_for(why, None),
            CallError::Failed(_) => None,
        }
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::NotSent(why) => f.write_str(why),
            CallError::Failed(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CallError {}

fn not_sent(why: impl ToString) -> CallError {
    CallError::NotSent(why.to_string())
}

type ListTools<'a> = Box<dyn FnMut(Option<&str>) -> Result<String, BoxError> + 'a>;
type CallTool<'a> = Box<dyn FnMut(ToolRequest) -> Result<String, BoxError> + 'a>;
type AnswerInput<'a> = Box<dyn FnMut(&str) -> Result<String, BoxError> + 'a>;

/// One `tools/call` to send. Every text is JSON.
#[derive(Debug, Clone)]
pub struct ToolRequest {
    /// The tool's name.
    pub name: String,
    /// The arguments, exactly as they were signed.
    pub arguments: String,
    /// The `_meta`, which holds the credential.
    pub meta: String,
    /// The answers to what the tool asked for, on a later round.
    pub input_responses: Option<String>,
    /// The server's `requestState`, on a later round.
    pub request_state: Option<String>,
}

/// Your MCP connection to one server. Keep one for the whole session: what the
/// server published first is remembered in it.
///
/// ```
/// use vouch_core::sdk::calls::{CallOptions, McpSession};
/// use vouch_core::sdk::AgentIdentity;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let agent = AgentIdentity::create()?;
/// // The two functions are your MCP client.
/// let mut session = McpSession::new(
///     |_cursor| {
///         Ok(r#"{"tools": [{"name": "read_customer", "inputSchema": {"type": "object"},
///             "_meta": {"com.vouch-protocol/intent": {"arguments": "all"}}}]}"#
///             .to_string())
///     },
///     |call| {
///         assert!(call.meta.contains("com.vouch-protocol/credential"));
///         Ok(r#"{"content": []}"#.to_string())
///     },
/// );
/// let options = CallOptions { target: Some("crm"), ..Default::default() };
/// agent.call_with(&mut session, "read_customer", r#"{"id": 7}"#, &options)?;
/// # Ok(())
/// # }
/// ```
pub struct McpSession<'a> {
    list_tools: ListTools<'a>,
    call_tool: CallTool<'a>,
    answer_input: Option<AnswerInput<'a>>,
    seen: Option<String>,
}

impl<'a> McpSession<'a> {
    /// `list_tools` gives the result of `tools/list` for a cursor (none for
    /// the first page); `call_tool` sends one call and gives its result.
    pub fn new(
        list_tools: impl FnMut(Option<&str>) -> Result<String, BoxError> + 'a,
        call_tool: impl FnMut(ToolRequest) -> Result<String, BoxError> + 'a,
    ) -> Self {
        McpSession {
            list_tools: Box::new(list_tools),
            call_tool: Box::new(call_tool),
            answer_input: None,
            seen: None,
        }
    }

    /// On MCP 2.x a tool may ask for more input. `answer` takes the
    /// `inputRequests` object and gives the `inputResponses` object. Each
    /// later round is signed afresh.
    pub fn answer_input(
        mut self,
        answer: impl FnMut(&str) -> Result<String, BoxError> + 'a,
    ) -> Self {
        self.answer_input = Some(Box::new(answer));
        self
    }
}

/// What [`AgentIdentity::call_with`] can also say.
#[derive(Debug, Clone)]
pub struct CallOptions<'a> {
    /// The name the server's policy checks calls against. Left out, it is the
    /// one your grant is for. It is never read from the server.
    pub target: Option<&'a str>,
    /// The grant, or grant chain, to sign under, as JSON text. Left out, it is
    /// the one `VOUCH_GRANT` names.
    pub parent_credential: Option<&'a str>,
    /// Sign each call with the identity's post-quantum key too. On by
    /// default; `false` signs with the Ed25519 key alone, for a key held
    /// elsewhere or a server that opted out.
    pub post_quantum: bool,
}

impl Default for CallOptions<'_> {
    fn default() -> Self {
        CallOptions {
            target: None,
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// The grant to sign under, the words that say which it is, and whether
/// `VOUCH_GRANT` named it.
fn grant(
    agent: &AgentIdentity,
    given: Option<&str>,
) -> Result<(Option<Value>, &'static str, bool), String> {
    if let Some(text) = given {
        let parsed = crate::authority_state::parse_json_no_duplicates(text)
            .map_err(|_| "parent_credential is not valid JSON".to_string())?;
        return Ok((Some(parsed), " under the grant", false));
    }
    let mut answer =
        identity_store::rules_json_text(json!({"fn": "grant", "did": agent.did()}).to_string())
            .map_err(|e| e.to_string())?;
    if let Some(why) = answer["refusal"].as_str() {
        return Err(why.to_string());
    }
    let parent = Some(answer["parentCredential"].take()).filter(|v| !v.is_null());
    Ok(match parent {
        Some(p) => (Some(p), " under the grant VOUCH_GRANT names", true),
        None => (None, "", false),
    })
}

/// Sign the core's `sign` object with `agent`.
fn issue(
    agent: &AgentIdentity,
    sign: &Value,
    parent: Option<Value>,
    post_quantum: bool,
) -> Result<String, String> {
    let mut intent = json!({
        "action": sign["action"], "target": sign["target"], "resource": sign["resource"],
    });
    if let Some(amount) = sign.get("amount") {
        intent["amount"] = amount.clone();
    }
    agent
        .issue(intent, sign["validSeconds"].as_i64(), parent, post_quantum)
        .map_err(|e| e.to_string())
}

impl AgentIdentity {
    /// Call `tool` on a guarded MCP server: sign exactly what the server
    /// publishes for it, then send it. `arguments` is a JSON object. What
    /// comes back is the result of `tools/call`, as JSON text; a refusal by
    /// the server comes back the same way.
    pub fn call(
        &self,
        session: &mut McpSession,
        tool: &str,
        arguments: &str,
    ) -> Result<String, CallError> {
        self.call_with(session, tool, arguments, &CallOptions::default())
    }

    /// [`Self::call`], naming the target or the grant.
    pub fn call_with(
        &self,
        session: &mut McpSession,
        tool: &str,
        arguments: &str,
        options: &CallOptions,
    ) -> Result<String, CallError> {
        let given = crate::authority_state::parse_json_no_duplicates(arguments).map_err(|e| {
            not_sent(format!(
                "{tool} was not sent: an argument has no JSON form ({e})"
            ))
        })?;
        let (parent, under, _) = grant(self, options.parent_credential)
            .map_err(|why| not_sent(format!("{tool} was not sent: {why}")))?;
        let mut listed = false;
        let answer = loop {
            let answer = rule(json!({
                "fn": "toolCall", "seen": session.seen, "tool": tool, "arguments": given,
                "target": options.target, "parentCredential": parent, "listed": listed,
            }))
            .map_err(not_sent)?;
            if let Some(why) = answer["refusal"].as_str() {
                return Err(not_sent(why));
            }
            if answer["list"] != true {
                break answer;
            }
            read_listing(session, tool)?;
            listed = true;
        };

        let sign = &answer["sign"];
        let rounds = &answer["rounds"];
        let arguments = answer["arguments"].to_string();
        let mut round = 0u64;
        let mut without_answers = 0u64;
        let mut responses: Option<String> = None;
        let mut state: Option<String> = None;
        loop {
            round += 1;
            if round > 1 && responses.is_none() {
                without_answers += 1;
            }
            if round > rounds["most"].as_u64().unwrap_or(1)
                || without_answers > rounds["mostWithoutAnswers"].as_u64().unwrap_or(0)
            {
                return Err(not_sent(rounds["tooMany"].as_str().unwrap_or_default()));
            }
            let start = match round {
                1 => format!("{tool} was not sent"),
                _ => rounds["notSent"].as_str().unwrap_or_default().to_string(),
            };
            let credential = issue(self, sign, parent.clone(), options.post_quantum)
                .map_err(|e| not_sent(format!("{start}: it cannot be signed{under} ({e})")))?;
            let credential: Value = serde_json::from_str(&credential).map_err(not_sent)?;
            let result = (session.call_tool)(ToolRequest {
                name: tool.to_string(),
                arguments: arguments.clone(),
                meta: json!({"com.vouch-protocol/credential": credential}).to_string(),
                input_responses: responses.take(),
                request_state: state.take(),
            })
            .map_err(CallError::Failed)?;
            let Some(answer_input) = session.answer_input.as_mut() else {
                return Ok(result);
            };
            let Ok(said) = serde_json::from_str::<Value>(&result) else {
                return Ok(result);
            };
            if said["resultType"] != "input_required" {
                return Ok(result);
            }
            if said["inputRequests"]
                .as_object()
                .is_some_and(|asked| !asked.is_empty())
            {
                let answered =
                    answer_input(&said["inputRequests"].to_string()).map_err(CallError::Failed)?;
                responses = Some(answered).filter(|a| a.trim() != "{}");
            }
            state = said["requestState"].as_str().map(String::from);
        }
    }
}

/// Every page of the server's `tools/list`, read by the core.
fn read_listing(session: &mut McpSession, tool: &str) -> Result<(), CallError> {
    let mut listing: Option<String> = None;
    let mut cursor: Option<String> = None;
    loop {
        let page = (session.list_tools)(cursor.as_deref()).map_err(CallError::Failed)?;
        let page: Value = serde_json::from_str(&page).map_err(|e| {
            not_sent(format!(
                "{tool} was not sent: the tool list is not JSON ({e})"
            ))
        })?;
        let next = page
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .map(String::from);
        let tools = page.get("tools").filter(|t| t.is_array());
        let answer = rule(json!({
            "fn": "readListing", "seen": session.seen, "listing": listing,
            "tools": tools.cloned().unwrap_or_else(|| json!([])),
            "last": next.is_none(), "tool": tool,
        }))
        .map_err(not_sent)?;
        if let Some(why) = answer["refusal"].as_str() {
            return Err(not_sent(why));
        }
        if next.is_none() {
            session.seen = answer["seen"].as_str().map(String::from);
            return Ok(());
        }
        listing = answer["listing"].as_str().map(String::from);
        cursor = next;
    }
}

/// A function an agent runs as a tool: its arguments, and the credential of
/// this call.
pub type Tool<'a> = Box<dyn Fn(&Value, &str) -> Result<Value, BoxError> + 'a>;

/// What [`sign_tools`] signs each call for.
#[derive(Clone, Copy)]
pub struct SignToolsOptions<'a> {
    /// A template for the target, such as `"billing-api"`. Left out, it is the
    /// grant's target, else the first of the arguments `target`, `url`,
    /// `endpoint`, `to`, `host` and `service` that is text, else
    /// `agent:tool-call`.
    pub target: Option<&'a str>,
    /// A template for the resource, such as `"invoices/{invoice_id}"`. Left
    /// out, it is the first of the arguments `resource`, `path`, `id`,
    /// `invoice_id`, `query` and `table` that is not null, else the function's
    /// name, as Python's `sign_tools` derives it.
    pub resource: Option<&'a str>,
    /// The argument that holds what a call spends.
    pub amount: Option<&'a str>,
    /// The grant, or grant chain, to sign under, as JSON text. Left out, it is
    /// the one `VOUCH_GRANT` names.
    pub parent_credential: Option<&'a str>,
    /// How long each credential lasts.
    pub valid_seconds: Option<i64>,
    /// Called with each credential before the function runs.
    pub on_signed: Option<&'a dyn Fn(&str)>,
    /// Sign each call with the identity's post-quantum key too. On by
    /// default; `false` signs with the Ed25519 key alone.
    pub post_quantum: bool,
}

impl Default for SignToolsOptions<'_> {
    fn default() -> Self {
        SignToolsOptions {
            target: None,
            resource: None,
            amount: None,
            parent_credential: None,
            valid_seconds: None,
            on_signed: None,
            post_quantum: true,
        }
    }
}

/// A function that signs each call before it runs.
pub struct SignedTool<'a> {
    agent: &'a AgentIdentity,
    name: String,
    tool: Tool<'a>,
    options: SignToolsOptions<'a>,
}

impl SignedTool<'_> {
    /// Sign this call, then run the function. `arguments` is an object. A call
    /// that cannot be signed does not run.
    pub fn run(&self, arguments: &Value) -> Result<Value, CallError> {
        let name = &self.name;
        let cannot = |why: String| not_sent(format!("{name} was not run: {why}"));
        let (parent, under, from_environment) =
            grant(self.agent, self.options.parent_credential).map_err(cannot)?;
        let answer = rule(json!({
            "fn": "functionCall", "name": name, "arguments": arguments,
            "target": self.options.target, "resource": self.options.resource,
            "amount": self.options.amount, "parentCredential": parent,
            "grantFromEnvironment": from_environment,
            "validSeconds": self.options.valid_seconds,
        }))
        .map_err(cannot)?;
        if let Some(why) = answer["refusal"].as_str() {
            return Err(not_sent(why));
        }
        let credential = issue(
            self.agent,
            &answer["sign"],
            parent,
            self.options.post_quantum,
        )
        .map_err(|e| cannot(format!("it cannot be signed{under} ({e})")))?;
        if let Some(on_signed) = self.options.on_signed {
            on_signed(&credential);
        }
        (self.tool)(&answer["arguments"], &credential).map_err(CallError::Failed)
    }
}

/// Wrap each function so that every call is signed by `agent` before it runs.
pub fn sign_tools<'a>(
    agent: &'a AgentIdentity,
    tools: Vec<(&str, Tool<'a>)>,
    options: SignToolsOptions<'a>,
) -> BTreeMap<String, SignedTool<'a>> {
    tools
        .into_iter()
        .map(|(name, tool)| {
            let signed = SignedTool {
                agent,
                name: name.to_string(),
                tool,
                options,
            };
            (name.to_string(), signed)
        })
        .collect()
}

/// Why [`call_resource`] could not make a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallResourceError(String);

impl fmt::Display for CallResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CallResourceError {}

/// What a call with these arguments must name as its resource, so the sending
/// side signs the same text a guard checks.
///
/// `arguments_json` is the call's arguments as a JSON object. An argument named
/// `credential` is left out. Without a `template` the resource is the canonical
/// text of all of them. With one, such as `reports/{path}`, it is the template
/// filled from them.
///
/// ```
/// use vouch_core::sdk::call_resource;
///
/// assert_eq!(call_resource(r#"{"to":"bob","amount":10}"#, None).unwrap(), r#"{"amount":10,"to":"bob"}"#);
/// assert_eq!(call_resource(r#"{"path":"q3"}"#, Some("reports/{path}")).unwrap(), "reports/q3");
/// assert!(call_resource(r#"{"path":"../secrets"}"#, Some("reports/{path}")).is_err());
/// ```
pub fn call_resource(
    arguments_json: &str,
    template: Option<&str>,
) -> Result<String, CallResourceError> {
    crate::call_text::resource_of_call(arguments_json, template).map_err(CallResourceError)
}
