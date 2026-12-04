//! hooks — the CATE hook contract as policy-named seams in the
//! composition (Sun Eater Arcade harvest C5, ADAPT).
//!
//! The harvest is the *contract* from Arcade's Logical Extensions
//! Webhook API (Access / Pre / Post hook points, `only`/`deny`
//! visibility, input/output overrides, response codes
//! `OK / CHECK_FAILED / RATE_LIMIT_EXCEEDED`) plus its one doctrinal
//! rule the estate adopts verbatim: **the failure mode is explicit
//! per-hook configuration** (`fail_closed` / `fail_open`), never a
//! global default. The Go example servers were not used (license
//! UNKNOWN — HARVEST-ARCADE.md §6, candidate C8 REJECT).
//!
//! Estate adaptation, per STITCH / policy-as-data: hook points are
//! seams in the dispatcher, hook behaviour is caller-supplied policy
//! data in the host config, and evaluation happens in-process against
//! built-in handlers. A hook naming the `webhook` handler declares
//! CATE's transport shape, but this composition ships no webhook
//! client: evaluating one is a hook *failure*, and the hook's stated
//! failure mode decides what that means. That keeps an unimplemented
//! transport from ever silently passing.
//!
//! Posture law (P7): a hook whose config omits `failure_mode` is a
//! configuration error in production posture. In development posture
//! the omission resolves to `FailClosed` — the resolution default is
//! the closed mode in every posture; silence never selects fail-open.

use serde_json::{json, Map, Value};

/// The three CATE hook points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPoint {
    /// Controls tool/seam *visibility* before anything runs.
    Access,
    /// Gates (and may rewrite) a call before execution.
    Pre,
    /// Validates (and may rewrite) a result before it is delivered.
    Post,
}

impl HookPoint {
    pub fn name(self) -> &'static str {
        match self {
            HookPoint::Access => "access",
            HookPoint::Pre => "pre",
            HookPoint::Post => "post",
        }
    }

    pub fn from_name(name: &str) -> Option<HookPoint> {
        match name {
            "access" => Some(HookPoint::Access),
            "pre" => Some(HookPoint::Pre),
            "post" => Some(HookPoint::Post),
            _ => None,
        }
    }
}

/// What happens when the hook itself fails (transport down, handler
/// error, invalid override). Stated per hook, in the host config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureMode {
    /// The hook's failure denies/fails the operation.
    FailClosed,
    /// The hook's failure is recorded and the operation proceeds.
    FailOpen,
}

impl FailureMode {
    pub fn name(self) -> &'static str {
        match self {
            FailureMode::FailClosed => "fail_closed",
            FailureMode::FailOpen => "fail_open",
        }
    }

    pub fn from_name(name: &str) -> Option<FailureMode> {
        match name {
            "fail_closed" => Some(FailureMode::FailClosed),
            "fail_open" => Some(FailureMode::FailOpen),
            _ => None,
        }
    }
}

/// The CATE response codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    Ok,
    CheckFailed,
    RateLimitExceeded,
}

impl ResponseCode {
    pub fn name(self) -> &'static str {
        match self {
            ResponseCode::Ok => "OK",
            ResponseCode::CheckFailed => "CHECK_FAILED",
            ResponseCode::RateLimitExceeded => "RATE_LIMIT_EXCEEDED",
        }
    }

    /// Any non-OK code stops the pipeline (CATE: any denial stops).
    pub fn is_denial(self) -> bool {
        self != ResponseCode::Ok
    }
}

/// A built-in in-process handler, built from host-config policy data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltinHandler {
    /// Pre: deny when any named field is present in the inputs.
    ForbidFields(Vec<String>),
    /// Pre: deny when any named field is absent from the inputs.
    RequireFields(Vec<String>),
    /// Access: CATE visibility — `only` (when present) is the whole
    /// allow-list and `deny` is ignored; otherwise `deny` subtracts.
    SeamAccess {
        only: Option<Vec<String>>,
        deny: Vec<String>,
    },
    /// Post: replace the named output fields with `"[redacted]"`.
    RedactFields(Vec<String>),
    /// The CATE webhook transport shape. This composition evaluates
    /// hooks in-process and ships no webhook client, so evaluating
    /// this handler is always a hook failure — the stated failure
    /// mode decides the outcome. It can never silently pass.
    Webhook { url: String },
}

impl BuiltinHandler {
    pub fn name(&self) -> &'static str {
        match self {
            BuiltinHandler::ForbidFields(_) => "forbid_fields",
            BuiltinHandler::RequireFields(_) => "require_fields",
            BuiltinHandler::SeamAccess { .. } => "seam_access",
            BuiltinHandler::RedactFields(_) => "redact_fields",
            BuiltinHandler::Webhook { .. } => "webhook",
        }
    }
}

/// One hook as declared in the host config (raw policy data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookConfig {
    pub name: String,
    pub point: HookPoint,
    /// `None` until resolved — the raw config may omit it, and the
    /// posture decides whether that is an error (see [`HookConfig::resolve`]).
    pub failure_mode: Option<FailureMode>,
    pub handler: BuiltinHandler,
}

/// One hook with its failure mode resolved — the only shape the
/// evaluation chain accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHook {
    pub name: String,
    pub point: HookPoint,
    pub failure_mode: FailureMode,
    pub handler: BuiltinHandler,
}

impl HookConfig {
    /// Resolve the failure mode under a posture. Production: an
    /// unstated failure mode is a configuration error (P7 — failure
    /// mode must be *stated*). Development: unstated resolves to
    /// `FailClosed`. No path resolves an omission to `FailOpen`.
    pub fn resolve(self, production: bool) -> Result<ResolvedHook, String> {
        let failure_mode = match self.failure_mode {
            Some(m) => m,
            None if production => {
                return Err(format!(
                    "hook {:?}: production posture requires an explicit failure_mode \
                     (\"fail_closed\" | \"fail_open\") — an unstated failure mode would \
                     make the hook's failure behaviour a default (Sun Eater P7)",
                    self.name
                ));
            }
            None => FailureMode::FailClosed,
        };
        Ok(ResolvedHook {
            name: self.name,
            point: self.point,
            failure_mode,
            handler: self.handler,
        })
    }
}

/// Parse the host config's `hooks` array (policy data) and resolve
/// every entry under the config's posture. Any malformed entry is a
/// configuration error — a hook that cannot be parsed cannot be
/// silently skipped.
pub fn parse_hook_configs(
    raw: Option<&Value>,
    production: bool,
) -> Result<Vec<ResolvedHook>, String> {
    let arr = match raw {
        None => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("host config: \"hooks\" must be an array".to_string()),
    };
    let mut out = Vec::new();
    for (i, entry) in arr.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| format!("host config: hooks[{i}] must be an object"))?;
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("host config: hooks[{i}] needs a non-empty \"name\""))?
            .to_string();
        let point_name = obj
            .get("point")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("host config: hook {name:?} needs a \"point\""))?;
        let point = HookPoint::from_name(point_name)
            .ok_or_else(|| format!("host config: hook {name:?}: point {point_name:?} not recognized (want \"access\" | \"pre\" | \"post\")"))?;
        let failure_mode = match obj.get("failure_mode") {
            None => None,
            Some(Value::String(s)) => Some(FailureMode::from_name(s).ok_or_else(|| {
                format!("host config: hook {name:?}: failure_mode {s:?} not recognized (want \"fail_closed\" | \"fail_open\")")
            })?),
            Some(_) => {
                return Err(format!(
                    "host config: hook {name:?}: \"failure_mode\" must be a string"
                ))
            }
        };
        let handler_name = obj
            .get("handler")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("host config: hook {name:?} needs a \"handler\""))?;
        let fields = |key: &str| -> Result<Vec<String>, String> {
            match obj.get(key) {
                None => Ok(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .ok_or_else(|| {
                                format!("host config: hook {name:?}: \"{key}\" entries must be non-empty strings")
                            })
                    })
                    .collect(),
                Some(_) => Err(format!(
                    "host config: hook {name:?}: \"{key}\" must be an array of strings"
                )),
            }
        };
        let handler = match handler_name {
            "forbid_fields" => {
                if point != HookPoint::Pre {
                    return Err(format!(
                        "host config: hook {name:?}: forbid_fields is a \"pre\" handler"
                    ));
                }
                BuiltinHandler::ForbidFields(fields("fields")?)
            }
            "require_fields" => {
                if point != HookPoint::Pre {
                    return Err(format!(
                        "host config: hook {name:?}: require_fields is a \"pre\" handler"
                    ));
                }
                BuiltinHandler::RequireFields(fields("fields")?)
            }
            "seam_access" => {
                if point != HookPoint::Access {
                    return Err(format!(
                        "host config: hook {name:?}: seam_access is an \"access\" handler"
                    ));
                }
                let only = match obj.get("only") {
                    None => None,
                    Some(_) => Some(fields("only")?),
                };
                BuiltinHandler::SeamAccess {
                    only,
                    deny: fields("deny")?,
                }
            }
            "redact_fields" => {
                if point != HookPoint::Post {
                    return Err(format!(
                        "host config: hook {name:?}: redact_fields is a \"post\" handler"
                    ));
                }
                BuiltinHandler::RedactFields(fields("fields")?)
            }
            "webhook" => {
                let url = obj
                    .get("url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!("host config: hook {name:?}: webhook handler needs a \"url\"")
                    })?
                    .to_string();
                BuiltinHandler::Webhook { url }
            }
            other => {
                return Err(format!(
                    "host config: hook {name:?}: handler {other:?} not recognized \
                     (want forbid_fields | require_fields | seam_access | redact_fields | webhook)"
                ))
            }
        };
        out.push(
            HookConfig {
                name,
                point,
                failure_mode,
                handler,
            }
            .resolve(production)
            .map_err(|e| format!("host config: {e}"))?,
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Evaluation — the chain semantics
// ---------------------------------------------------------------------------

/// A hook failure absorbed by a `fail_open` hook: recorded, never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookIncident {
    pub hook: String,
    pub detail: String,
}

impl HookIncident {
    pub fn to_json(&self) -> Value {
        json!({"hook": self.hook, "detail": self.detail})
    }
}

/// The result of running the Access chain for one seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessOutcome {
    Allowed { incidents: Vec<HookIncident> },
    Denied { hook: String, detail: String },
}

/// The result of running the Pre chain over a call's inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreOutcome {
    Proceed {
        /// The inputs after every hook's overrides accumulated.
        inputs: Value,
        incidents: Vec<HookIncident>,
    },
    Denied {
        hook: String,
        code: ResponseCode,
        detail: String,
    },
}

/// The result of running the Post chain over a call's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostOutcome {
    Deliver {
        output: Value,
        incidents: Vec<HookIncident>,
    },
    /// A fail-closed post hook failed: the output is not delivered
    /// as-is. (On the dispatcher path the effect already happened
    /// and is receipted; this fails the *delivery*, CATE's rule that
    /// an invalid transformation fails the call.)
    Failed { hook: String, detail: String },
}

/// The hook chain for one run: the resolved hooks, in config order.
#[derive(Debug, Clone, Default)]
pub struct HookChain {
    pub hooks: Vec<ResolvedHook>,
}

impl HookChain {
    pub fn new(hooks: Vec<ResolvedHook>) -> HookChain {
        HookChain { hooks }
    }

    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }

    fn at(&self, point: HookPoint) -> impl Iterator<Item = &ResolvedHook> {
        self.hooks.iter().filter(move |h| h.point == point)
    }

    /// Access: hooks are consulted in order; the first exclusion
    /// denies. `only` wins over `deny` within a hook (CATE).
    pub fn run_access(&self, seam: &str) -> AccessOutcome {
        let mut incidents = Vec::new();
        for hook in self.at(HookPoint::Access) {
            match &hook.handler {
                BuiltinHandler::SeamAccess { only, deny } => {
                    let excluded = match only {
                        Some(only) => !only.iter().any(|s| s == seam),
                        None => deny.iter().any(|s| s == seam),
                    };
                    if excluded {
                        return AccessOutcome::Denied {
                            hook: hook.name.clone(),
                            detail: format!("access hook {:?} excludes seam {seam:?}", hook.name),
                        };
                    }
                }
                BuiltinHandler::Webhook { .. } => {
                    let detail = format!(
                        "access hook {:?}: webhook transport is not evaluated in-process",
                        hook.name
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return AccessOutcome::Denied {
                                hook: hook.name.clone(),
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
                other => {
                    // parse_hook_configs keeps handlers at their own
                    // points; a mismatched handler here is a defect in
                    // the chain's construction, treated as a failure.
                    let detail = format!(
                        "access hook {:?}: handler {} is not an access handler",
                        hook.name,
                        other.name()
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return AccessOutcome::Denied {
                                hook: hook.name.clone(),
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
            }
        }
        AccessOutcome::Allowed { incidents }
    }

    /// Pre: hooks gate the call in order. A denial code stops the
    /// pipeline; overrides accumulate into the inputs the next hook
    /// (and then the call) sees.
    pub fn run_pre(&self, inputs: &Value) -> PreOutcome {
        // The inputs the next hook sees. Built-in pre handlers gate
        // but never override today, so this is never reassigned; the
        // binding exists so an overriding handler accumulates here.
        let current = inputs.clone();
        let mut incidents = Vec::new();
        for hook in self.at(HookPoint::Pre) {
            match &hook.handler {
                BuiltinHandler::ForbidFields(fields) => {
                    if let Some(obj) = current.as_object() {
                        if let Some(f) = fields.iter().find(|f| obj.contains_key(*f)) {
                            return PreOutcome::Denied {
                                hook: hook.name.clone(),
                                code: ResponseCode::CheckFailed,
                                detail: format!(
                                    "pre hook {:?} (forbid_fields): field {f:?} is forbidden",
                                    hook.name
                                ),
                            };
                        }
                    }
                }
                BuiltinHandler::RequireFields(fields) => {
                    let missing = fields.iter().find(|f| {
                        current
                            .as_object()
                            .map(|o| !o.contains_key(*f))
                            .unwrap_or(true)
                    });
                    if let Some(f) = missing {
                        return PreOutcome::Denied {
                            hook: hook.name.clone(),
                            code: ResponseCode::CheckFailed,
                            detail: format!(
                                "pre hook {:?} (require_fields): field {f:?} is required",
                                hook.name
                            ),
                        };
                    }
                }
                BuiltinHandler::Webhook { .. } => {
                    let detail = format!(
                        "pre hook {:?}: webhook transport is not evaluated in-process",
                        hook.name
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return PreOutcome::Denied {
                                hook: hook.name.clone(),
                                code: ResponseCode::CheckFailed,
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
                other => {
                    let detail = format!(
                        "pre hook {:?}: handler {} is not a pre handler",
                        hook.name,
                        other.name()
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return PreOutcome::Denied {
                                hook: hook.name.clone(),
                                code: ResponseCode::CheckFailed,
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
            }
        }
        PreOutcome::Proceed {
            inputs: current,
            incidents,
        }
    }

    /// Post: hooks validate/transform the output in order. The
    /// redaction override replaces fields; an override that cannot
    /// apply (non-object output) is a hook failure.
    pub fn run_post(&self, output: &Value) -> PostOutcome {
        let mut current = output.clone();
        let mut incidents = Vec::new();
        for hook in self.at(HookPoint::Post) {
            match &hook.handler {
                BuiltinHandler::RedactFields(fields) => match current.as_object_mut() {
                    Some(obj) => {
                        for f in fields {
                            if obj.contains_key(f) {
                                obj.insert(f.clone(), json!("[redacted]"));
                            }
                        }
                    }
                    None => {
                        let detail = format!(
                            "post hook {:?} (redact_fields): output is not an object; \
                                 the override cannot apply",
                            hook.name
                        );
                        match hook.failure_mode {
                            FailureMode::FailClosed => {
                                return PostOutcome::Failed {
                                    hook: hook.name.clone(),
                                    detail,
                                }
                            }
                            FailureMode::FailOpen => incidents.push(HookIncident {
                                hook: hook.name.clone(),
                                detail,
                            }),
                        }
                    }
                },
                BuiltinHandler::Webhook { .. } => {
                    let detail = format!(
                        "post hook {:?}: webhook transport is not evaluated in-process",
                        hook.name
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return PostOutcome::Failed {
                                hook: hook.name.clone(),
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
                other => {
                    let detail = format!(
                        "post hook {:?}: handler {} is not a post handler",
                        hook.name,
                        other.name()
                    );
                    match hook.failure_mode {
                        FailureMode::FailClosed => {
                            return PostOutcome::Failed {
                                hook: hook.name.clone(),
                                detail,
                            }
                        }
                        FailureMode::FailOpen => incidents.push(HookIncident {
                            hook: hook.name.clone(),
                            detail,
                        }),
                    }
                }
            }
        }
        PostOutcome::Deliver {
            output: current,
            incidents,
        }
    }

    /// The report projection: every configured hook, its point and
    /// its *stated* failure mode — the run report shows the policy
    /// the run executed under, including any fail-open hooks.
    pub fn describe(&self) -> Value {
        Value::Array(
            self.hooks
                .iter()
                .map(|h| {
                    json!({
                        "name": h.name,
                        "point": h.point.name(),
                        "failure_mode": h.failure_mode.name(),
                        "handler": h.handler.name(),
                    })
                })
                .collect(),
        )
    }
}

/// Apply a post-chain output (a JSON object) back onto a report map:
/// keys in the output replace keys in the map. Used by the
/// dispatcher's report stage, whose report *is* the run's output.
pub fn apply_post_output(map: &mut Map<String, Value>, output: Value) {
    if let Value::Object(obj) = output {
        for (k, v) in obj {
            map.insert(k, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(
        name: &str,
        point: HookPoint,
        mode: FailureMode,
        handler: BuiltinHandler,
    ) -> ResolvedHook {
        ResolvedHook {
            name: name.to_string(),
            point,
            failure_mode: mode,
            handler,
        }
    }

    #[test]
    fn production_requires_a_stated_failure_mode() {
        let raw = json!([{
            "name": "gate", "point": "pre", "handler": "forbid_fields",
            "fields": ["grant"]
        }]);
        let err = parse_hook_configs(Some(&raw), true).unwrap_err();
        assert!(err.contains("failure_mode"), "{err}");
        // Development resolves the omission — to fail_closed, never open.
        let hooks = parse_hook_configs(Some(&raw), false).unwrap();
        assert_eq!(hooks[0].failure_mode, FailureMode::FailClosed);
        // An explicit fail_open is policy data and is preserved as stated.
        let raw = json!([{
            "name": "gate", "point": "pre", "handler": "forbid_fields",
            "fields": ["grant"], "failure_mode": "fail_open"
        }]);
        let hooks = parse_hook_configs(Some(&raw), true).unwrap();
        assert_eq!(hooks[0].failure_mode, FailureMode::FailOpen);
    }

    #[test]
    fn malformed_hook_configs_are_config_errors() {
        // Unknown handler.
        let raw = json!([{"name": "h", "point": "pre", "handler": "nope",
                          "failure_mode": "fail_closed"}]);
        assert!(parse_hook_configs(Some(&raw), true).is_err());
        // Handler at the wrong point.
        let raw = json!([{"name": "h", "point": "post", "handler": "forbid_fields",
                          "fields": [], "failure_mode": "fail_closed"}]);
        assert!(parse_hook_configs(Some(&raw), true).is_err());
        // Unknown failure mode value.
        let raw = json!([{"name": "h", "point": "pre", "handler": "forbid_fields",
                          "fields": [], "failure_mode": "fail_sometimes"}]);
        assert!(parse_hook_configs(Some(&raw), true).is_err());
        // Absent hooks = empty chain, not an error.
        assert!(parse_hook_configs(None, true).unwrap().is_empty());
    }

    #[test]
    fn pre_forbid_and_require_fields() {
        let chain = HookChain::new(vec![
            hook(
                "no-grant",
                HookPoint::Pre,
                FailureMode::FailClosed,
                BuiltinHandler::ForbidFields(vec!["grant".to_string()]),
            ),
            hook(
                "need-seam",
                HookPoint::Pre,
                FailureMode::FailClosed,
                BuiltinHandler::RequireFields(vec!["constraint_log".to_string()]),
            ),
        ]);
        // Forbidden field present → CHECK_FAILED naming the hook.
        match chain.run_pre(&json!({"grant": "x", "constraint_log": {}})) {
            PreOutcome::Denied { hook, code, detail } => {
                assert_eq!(hook, "no-grant");
                assert_eq!(code, ResponseCode::CheckFailed);
                assert!(detail.contains("grant"), "{detail}");
            }
            other => panic!("expected denial, got {other:?}"),
        }
        // Required field missing → denied by the second hook.
        match chain.run_pre(&json!({"brief_markdown": "x"})) {
            PreOutcome::Denied { hook, .. } => assert_eq!(hook, "need-seam"),
            other => panic!("expected denial, got {other:?}"),
        }
        // Conforming inputs proceed unchanged.
        match chain.run_pre(&json!({"constraint_log": {"seam": "merge"}})) {
            PreOutcome::Proceed { inputs, incidents } => {
                assert_eq!(inputs["constraint_log"]["seam"], json!("merge"));
                assert!(incidents.is_empty());
            }
            other => panic!("expected proceed, got {other:?}"),
        }
    }

    #[test]
    fn access_only_wins_over_deny() {
        let chain = HookChain::new(vec![hook(
            "vis",
            HookPoint::Access,
            FailureMode::FailClosed,
            BuiltinHandler::SeamAccess {
                only: Some(vec!["merge".to_string()]),
                deny: vec!["merge".to_string()],
            },
        )]);
        // `only` present: deny is ignored (CATE) — merge is visible.
        assert!(matches!(
            chain.run_access("merge"),
            AccessOutcome::Allowed { .. }
        ));
        // …and everything outside `only` is excluded.
        assert!(matches!(
            chain.run_access("injection"),
            AccessOutcome::Denied { .. }
        ));
        // Without `only`, deny subtracts.
        let chain = HookChain::new(vec![hook(
            "vis",
            HookPoint::Access,
            FailureMode::FailClosed,
            BuiltinHandler::SeamAccess {
                only: None,
                deny: vec!["injection".to_string()],
            },
        )]);
        assert!(matches!(
            chain.run_access("injection"),
            AccessOutcome::Denied { .. }
        ));
        assert!(matches!(
            chain.run_access("merge"),
            AccessOutcome::Allowed { .. }
        ));
    }

    #[test]
    fn webhook_hook_failure_follows_its_stated_mode() {
        // fail_closed: an unevaluatable hook denies — never silently passes.
        let chain = HookChain::new(vec![hook(
            "ext",
            HookPoint::Pre,
            FailureMode::FailClosed,
            BuiltinHandler::Webhook {
                url: "https://hooks.example/pre".to_string(),
            },
        )]);
        assert!(matches!(
            chain.run_pre(&json!({})),
            PreOutcome::Denied { .. }
        ));
        // fail_open: the failure is an incident on the record, and the
        // call proceeds.
        let chain = HookChain::new(vec![hook(
            "ext",
            HookPoint::Pre,
            FailureMode::FailOpen,
            BuiltinHandler::Webhook {
                url: "https://hooks.example/pre".to_string(),
            },
        )]);
        match chain.run_pre(&json!({})) {
            PreOutcome::Proceed { incidents, .. } => {
                assert_eq!(incidents.len(), 1);
                assert_eq!(incidents[0].hook, "ext");
            }
            other => panic!("expected proceed with incident, got {other:?}"),
        }
    }

    #[test]
    fn post_redaction_and_invalid_override() {
        let chain = HookChain::new(vec![hook(
            "pii",
            HookPoint::Post,
            FailureMode::FailClosed,
            BuiltinHandler::RedactFields(vec!["detail".to_string()]),
        )]);
        match chain.run_post(&json!({"verdict": "DENIED", "detail": "raw text"})) {
            PostOutcome::Deliver { output, .. } => {
                assert_eq!(output["detail"], json!("[redacted]"));
                assert_eq!(output["verdict"], json!("DENIED"));
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        // Redaction over a non-object output cannot apply: fail_closed
        // fails the delivery; fail_open delivers the original + incident.
        match chain.run_post(&json!("a string result")) {
            PostOutcome::Failed { hook, .. } => assert_eq!(hook, "pii"),
            other => panic!("expected failed delivery, got {other:?}"),
        }
        let chain = HookChain::new(vec![hook(
            "pii",
            HookPoint::Post,
            FailureMode::FailOpen,
            BuiltinHandler::RedactFields(vec!["detail".to_string()]),
        )]);
        match chain.run_post(&json!("a string result")) {
            PostOutcome::Deliver { output, incidents } => {
                assert_eq!(output, json!("a string result"));
                assert_eq!(incidents.len(), 1);
            }
            other => panic!("expected deliver with incident, got {other:?}"),
        }
    }

    #[test]
    fn describe_shows_stated_policy() {
        let chain = HookChain::new(vec![hook(
            "ext",
            HookPoint::Post,
            FailureMode::FailOpen,
            BuiltinHandler::Webhook {
                url: "https://hooks.example/post".to_string(),
            },
        )]);
        let d = chain.describe();
        assert_eq!(d[0]["failure_mode"], json!("fail_open"));
        assert_eq!(d[0]["point"], json!("post"));
        assert_eq!(d[0]["handler"], json!("webhook"));
    }
}
