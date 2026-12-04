//! Sun Eater §7 — api_misuse prevention guards (PAIN-TAXONOMY-API-MISUSE).
//!
//! The Pain Graph taxonomy names 12 mechanism classes (AM-01..AM-12)
//! by which API misuse crashes or corrupts agent-framework runs. This
//! module is the estate-side prevention layer for the classes whose
//! missing capability lives at the manifest/dispatch contract seam:
//! typed, fail-closed checks that run *before* execution (or, for
//! output-side classes, before the result is consumed), each returning
//! a [`GuardViolation`] carrying the taxonomy class and the typed
//! error-kind wire name from the Arcade C1 contract
//! (`guardwire-graph::toolerr::ErrorKind`) where one exists.
//!
//! Enforcement points: `organelle-host` consults these guards in
//! `authorize` (AM-02 preflight; AM-01/AM-05 via the schema checker)
//! and in `invoke_resolved` before a result is released to the caller
//! (AM-04 output, AM-07 empty, AM-11 acknowledgement). The remaining
//! guards are composition-time checks (AM-03, AM-06, AM-10) and
//! preflight/harness checks (AM-09, AM-12) invoked by the surfaces
//! that compose or forward calls.

use crate::{
    Availability, ContractAnnotations, EmptyResultPolicy, ExecutionModel, ReadBeforeWrite,
    StateContract,
};
use serde_json::Value;
use std::collections::BTreeSet;

/// Wire name of the C1 kind for a wrong-typed / wrong-shaped input.
pub const KIND_BAD_INPUT_VALUE: &str = "TOOL_RUNTIME_BAD_INPUT_VALUE";
/// Wire name of the C1 kind for an output that violates its schema.
pub const KIND_BAD_OUTPUT_VALUE: &str = "TOOL_RUNTIME_BAD_OUTPUT_VALUE";
/// Wire name of the C1 kind for a call that cannot proceed because a
/// required surface/context is absent (AM-02's taxonomy-named kind).
pub const KIND_CONTEXT_REQUIRED: &str = "TOOL_RUNTIME_CONTEXT_REQUIRED";
/// Wire name of the C1 terminal kind.
pub const KIND_FATAL: &str = "TOOL_RUNTIME_FATAL";
/// Estate extension kind (not one of Arcade's 21): an empty result
/// surfaced as a named, retry-annotated outcome instead of an untyped
/// exception or a fake payload (AM-07). Retry annotation:
/// `can_retry = true` — the per-class retry policy decides the action.
pub const KIND_EMPTY_RESULT: &str = "TOOL_RUNTIME_EMPTY_RESULT";

/// One prevention-guard violation: which taxonomy class fired, the
/// typed kind a caller should surface, the field/symbol it names, and
/// a human-readable message. Guards return these instead of bare
/// strings so the dispatch seam can receipt the *typed* cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardViolation {
    pub class_id: &'static str,
    pub kind_name: &'static str,
    pub field: String,
    pub message: String,
}

impl GuardViolation {
    fn new(class_id: &'static str, kind_name: &'static str, field: impl Into<String>, message: impl Into<String>) -> Self {
        GuardViolation {
            class_id,
            kind_name,
            field: field.into(),
            message: message.into(),
        }
    }

    /// One-line rendering for host denial reasons / receipts:
    /// `AM-01 TOOL_RUNTIME_BAD_INPUT_VALUE $.count: expected type integer, found string`.
    pub fn describe(&self) -> String {
        format!(
            "{} {} {}: {}",
            self.class_id, self.kind_name, self.field, self.message
        )
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ---------------------------------------------------------------------------
// AM-01 / AM-04 / AM-05 — typed schema walk (input, output, value domains)
// ---------------------------------------------------------------------------

/// Typed walk over the same JSON-Schema subset the manifest checker
/// enforces (type / required / properties / items / enum / minimum /
/// maximum / minLength / maxLength / pattern), producing structured
/// violations instead of strings. `kind_name`/`class_id` distinguish
/// the input side (AM-01) from the output side (AM-04); value-domain
/// violations (enum/range/pattern) carry AM-05 on the input side.
fn walk_schema(
    schema: &Value,
    input: &Value,
    path: &str,
    class_id: &'static str,
    kind_name: &'static str,
    domain_class: &'static str,
    errs: &mut Vec<GuardViolation>,
) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(t) = obj.get("type").and_then(|v| v.as_str()) {
        let ok = match t {
            "object" => input.is_object(),
            "array" => input.is_array(),
            "string" => input.is_string(),
            "number" => input.is_number(),
            "integer" => input.as_i64().is_some() || input.as_u64().is_some(),
            "boolean" => input.is_boolean(),
            "null" => input.is_null(),
            _ => true,
        };
        if !ok {
            errs.push(GuardViolation::new(
                class_id,
                kind_name,
                path,
                format!("expected type {t}, found {}", type_name(input)),
            ));
            return;
        }
    }
    if let Some(req) = obj.get("required").and_then(|v| v.as_array()) {
        if let Some(map) = input.as_object() {
            for r in req.iter().filter_map(|v| v.as_str()) {
                if !map.contains_key(r) {
                    errs.push(GuardViolation::new(
                        class_id,
                        kind_name,
                        format!("{path}.{r}"),
                        "missing required property",
                    ));
                }
            }
        }
    }
    if let (Some(props), Some(map)) = (
        obj.get("properties").and_then(|v| v.as_object()),
        input.as_object(),
    ) {
        for (k, sub) in props {
            if let Some(v) = map.get(k) {
                walk_schema(sub, v, &format!("{path}.{k}"), class_id, kind_name, domain_class, errs);
            }
        }
    }
    if let (Some(items), Some(arr)) = (obj.get("items"), input.as_array()) {
        for (i, v) in arr.iter().enumerate() {
            walk_schema(items, v, &format!("{path}[{i}]"), class_id, kind_name, domain_class, errs);
        }
    }
    if let Some(enm) = obj.get("enum").and_then(|v| v.as_array()) {
        if !enm.contains(input) {
            errs.push(GuardViolation::new(
                domain_class,
                kind_name,
                path,
                "value not in declared enum domain",
            ));
        }
    }
    if let Some(n) = obj.get("minimum").and_then(|v| v.as_f64()) {
        if input.as_f64().is_some_and(|x| x < n) {
            errs.push(GuardViolation::new(
                domain_class,
                kind_name,
                path,
                format!("value below declared minimum {n}"),
            ));
        }
    }
    if let Some(n) = obj.get("maximum").and_then(|v| v.as_f64()) {
        if input.as_f64().is_some_and(|x| x > n) {
            errs.push(GuardViolation::new(
                domain_class,
                kind_name,
                path,
                format!("value above declared maximum {n}"),
            ));
        }
    }
    if let Some(n) = obj.get("minLength").and_then(|v| v.as_u64()) {
        if input.as_str().is_some_and(|s| s.len() < n as usize) {
            errs.push(GuardViolation::new(
                domain_class,
                kind_name,
                path,
                format!("shorter than declared minLength {n}"),
            ));
        }
    }
    if let Some(n) = obj.get("maxLength").and_then(|v| v.as_u64()) {
        if input.as_str().is_some_and(|s| s.len() > n as usize) {
            errs.push(GuardViolation::new(
                domain_class,
                kind_name,
                path,
                format!("longer than declared maxLength {n}"),
            ));
        }
    }
    if let Some(p) = obj.get("pattern").and_then(|v| v.as_str()) {
        if let Some(s) = input.as_str() {
            match regex::Regex::new(p) {
                Ok(re) => {
                    if !re.is_match(s) {
                        errs.push(GuardViolation::new(
                            domain_class,
                            kind_name,
                            path,
                            format!("value does not match declared pattern {p}"),
                        ));
                    }
                }
                Err(_) => errs.push(GuardViolation::new(
                    domain_class,
                    kind_name,
                    path,
                    "declared pattern does not compile (fail-closed)",
                )),
            }
        }
    }
}

/// AM-01 — call-site argument-contract check: validate `input`
/// against the contract's declared input schema *before dispatch*,
/// with typed violations. This is the checker the taxonomy found
/// missing outside the MCP seam; the host's `authorize` runs the same
/// schema through it so a rejection names the field, the expected
/// type, and the found type — never an untyped callee exception.
pub fn check_args_typed(schema: &Value, input: &Value) -> Result<(), Vec<GuardViolation>> {
    let mut errs = Vec::new();
    walk_schema(schema, input, "$", "AM-01", KIND_BAD_INPUT_VALUE, "AM-05", &mut errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

/// AM-04 (output side) — validate a tool's result against its
/// declared output schema before any consumer sees it. The input
/// side of AM-04 is [`check_args_typed`] / the manifest input
/// checker; this is the half the taxonomy found missing entirely.
pub fn check_output_typed(schema: &Value, output: &Value) -> Result<(), Vec<GuardViolation>> {
    let mut errs = Vec::new();
    walk_schema(schema, output, "$", "AM-04", KIND_BAD_OUTPUT_VALUE, "AM-04", &mut errs);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

// ---------------------------------------------------------------------------
// AM-02 — capability-availability preflight
// ---------------------------------------------------------------------------

/// AM-02 — availability preflight: if the probed feature matrix says
/// this op's surface is unimplemented on the target, refuse *before
/// execution* with the taxonomy's typed kind. Absent annotation =
/// never probed: the preflight passes the call to the ordinary gates
/// (availability UNKNOWN is not silently treated as implemented —
/// it is simply not this guard's claim; see the receipt).
pub fn preflight_availability(
    ann: Option<&ContractAnnotations>,
    op: &str,
) -> Result<(), GuardViolation> {
    if let Some(a) = ann {
        if a.availability == Some(Availability::Unimplemented) {
            return Err(GuardViolation::new(
                "AM-02",
                KIND_CONTEXT_REQUIRED,
                op,
                "surface probed Unimplemented for this provider/tool; call refused pre-execution",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AM-03 — version-pinned API surface registry
// ---------------------------------------------------------------------------

/// AM-03 — a registry of API surfaces keyed by (tool, version): the
/// symbol set each pinned version actually exposes. Composition
/// checks a workflow's called symbols against the surface of the
/// version it is pinned to, so a removed/deprecated symbol is a
/// composition-time rejection naming the symbol and the version —
/// not a runtime surprise.
#[derive(Debug, Default)]
pub struct SurfaceRegistry {
    surfaces: std::collections::BTreeMap<(String, String), BTreeSet<String>>,
}

impl SurfaceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the symbol set exposed by `tool` at `version`.
    pub fn register_surface(
        &mut self,
        tool: impl Into<String>,
        version: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) {
        self.surfaces.insert(
            (tool.into(), version.into()),
            symbols.into_iter().map(Into::into).collect(),
        );
    }

    /// Composition check: every symbol in `called` must exist in the
    /// surface of `tool@pinned_version`. An unregistered pin fails
    /// closed (the version's surface is UNKNOWN, so nothing may be
    /// claimed against it).
    pub fn check_pin(
        &self,
        tool: &str,
        pinned_version: &str,
        called: &[&str],
    ) -> Result<(), Vec<GuardViolation>> {
        let key = (tool.to_string(), pinned_version.to_string());
        let Some(surface) = self.surfaces.get(&key) else {
            return Err(vec![GuardViolation::new(
                "AM-03",
                KIND_FATAL,
                tool,
                format!("no registered API surface for pinned version {pinned_version} (fail-closed)"),
            )]);
        };
        let errs: Vec<GuardViolation> = called
            .iter()
            .filter(|s| !surface.contains(**s))
            .map(|s| {
                GuardViolation::new(
                    "AM-03",
                    KIND_FATAL,
                    format!("{tool}.{s}"),
                    format!("symbol not present in {tool}@{pinned_version} surface (removed or never existed)"),
                )
            })
            .collect();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

// ---------------------------------------------------------------------------
// AM-06 — execution-model agreement
// ---------------------------------------------------------------------------

/// AM-06 — composition-time execution-model agreement. Rules:
/// an Async callee requires an Async caller; a Streaming callee
/// requires a Streaming caller *and* a declared consumer; a Sync
/// callee composes under any caller (its result is already a value).
/// A mismatch is a composition rejection naming the models — the
/// failure the corpus records as un-awaited coroutines and streaming
/// consumed as unary never gets to run.
pub fn check_execution_model(
    caller: ExecutionModel,
    callee: ExecutionModel,
    consumer_declared: bool,
) -> Result<(), GuardViolation> {
    use ExecutionModel::*;
    match (caller, callee) {
        (_, Sync) => Ok(()),
        (Async, Async) => Ok(()),
        (Streaming, Streaming) if consumer_declared => Ok(()),
        (Streaming, Streaming) => Err(GuardViolation::new(
            "AM-06",
            KIND_FATAL,
            "execution_model",
            "streaming callee has no declared consumer",
        )),
        _ => Err(GuardViolation::new(
            "AM-06",
            KIND_FATAL,
            "execution_model",
            format!(
                "execution-model mismatch: {caller:?} consumer cannot drive a {callee:?} tool"
            ),
        )),
    }
}

// ---------------------------------------------------------------------------
// AM-07 — typed empty result
// ---------------------------------------------------------------------------

/// AM-07 — classify an empty result. Returns `Some(violation)` when
/// the op's declared policy is `TypedError` and the result is empty
/// (JSON null or an empty string): the dispatcher surfaces the typed
/// empty-result outcome instead of letting the empty value propagate
/// as an untyped exception or a fake payload. `None` = not an
/// AM-07 event (non-empty result, or policy allows empties).
pub fn classify_empty_result(
    ann: Option<&ContractAnnotations>,
    op: &str,
    output: &Value,
) -> Option<GuardViolation> {
    if ann.and_then(|a| a.empty_result) != Some(EmptyResultPolicy::TypedError) {
        return None;
    }
    let empty = output.is_null() || output.as_str().is_some_and(|s| s.is_empty());
    if !empty {
        return None;
    }
    Some(GuardViolation::new(
        "AM-07",
        KIND_EMPTY_RESULT,
        op,
        "tool returned an empty result; surfaced as a typed, retry-annotated outcome (can_retry=true) for the per-class retry policy",
    ))
}

// ---------------------------------------------------------------------------
// AM-09 — import-surface preflight
// ---------------------------------------------------------------------------

/// Extract the top-level module names a Python-style payload imports
/// (`import a.b` / `from a.b import …`). Line-based and deliberately
/// conservative: it names what the payload *declares* it needs, which
/// is exactly what a preflight can check before execution.
pub fn scan_imports(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in source.lines() {
        let line = line.trim();
        let rest = if let Some(r) = line.strip_prefix("import ") {
            Some(r)
        } else if let Some(r) = line.strip_prefix("from ") {
            r.split_whitespace().next()
        } else {
            None
        };
        if let Some(r) = rest {
            let first = r.split(',').next().unwrap_or("").trim();
            let module = first.split_whitespace().next().unwrap_or("");
            let top = module.split('.').next().unwrap_or("");
            if !top.is_empty() && !out.iter().any(|m: &String| m == top) {
                out.push(top.to_string());
            }
        }
    }
    out
}

/// AM-09 — import-surface preflight: every module the payload imports
/// must be (a) on the sandbox's declared allowlist and (b) actually
/// installed. Undeclared → refused naming the module; declared but
/// absent → refused naming the absence. Neither reaches the run, so
/// neither surfaces as an in-run ImportError.
pub fn check_import_surface(
    source: &str,
    allowlist: &BTreeSet<String>,
    installed: &BTreeSet<String>,
) -> Result<(), Vec<GuardViolation>> {
    let errs: Vec<GuardViolation> = scan_imports(source)
        .into_iter()
        .filter_map(|m| {
            if !allowlist.contains(&m) {
                Some(GuardViolation::new(
                    "AM-09",
                    KIND_FATAL,
                    m.clone(),
                    format!("import of '{m}' is not on the sandbox's declared allowlist"),
                ))
            } else if !installed.contains(&m) {
                Some(GuardViolation::new(
                    "AM-09",
                    KIND_FATAL,
                    m.clone(),
                    format!("module '{m}' is allowlisted but absent from the sandbox"),
                ))
            } else {
                None
            }
        })
        .collect();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

// ---------------------------------------------------------------------------
// AM-09 adapter — installed-set extraction for file-tree payloads
// (litebox guest admission; see sun-eater/integration/AM09-ADAPTER-RECEIPT.md)
//
// `check_import_surface` above is the pure guard: payload source +
// declared allowlist + installed set. A consumer whose payload arrives
// as files (an ELF-carried interpreter script delivered as a file tree)
// has no source string and no installed set until someone extracts
// them from the delivered trees. That extraction lives here, next to
// the guard, so the consumer and the guard can never drift into two
// definitions of "installed": the host supplies the trees it is about
// to deliver and the payload script's path; the guard derives the rest.
// ---------------------------------------------------------------------------

use std::path::Path;

/// Is `name` a plausible top-level Python module name (identifier-ish:
/// non-empty, not starting with a digit, word characters only)?
/// Deliberately conservative — a name this rejects is simply not
/// counted as installed, which fails the payload closed at preflight
/// rather than waving it through.
fn is_module_name(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().next().unwrap().is_ascii_digit()
        && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Collect the directories under `dir` (inclusive) named
/// `site-packages` or `dist-packages` — the interpreter-convention
/// module roots inside a delivered tree. Symlinks are never followed
/// (mirrors the litebox tar builder's walk: symlinks are skipped, so
/// what the guest sees is what this walk sees).
fn collect_package_roots(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name == "site-packages" || name == "dist-packages" {
        out.push(dir.to_path_buf());
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            collect_package_roots(&entry.path(), out);
        }
    }
}

/// AM-09 adapter — derive the installed top-level module set from the
/// file trees a host is about to deliver to a payload.
///
/// A directory counts as a *module root* when it is:
/// (a) an allowlisted directory entry itself (the governor delivers
///     that tree as a unit; its top level is a root),
/// (b) the directory containing the payload script (an interpreter
///     puts the script's own directory on the module search path), or
/// (c) a `site-packages` / `dist-packages` directory anywhere inside
///     a delivered tree (interpreter convention).
///
/// A root's immediate children contribute: `<m>.py` → module `m`;
/// `<m>/__init__.py` → package `m`. Anything deeper is NOT counted:
/// namespace packages (a directory without `__init__.py`), modules
/// importable only via nested non-root directories, and interpreter
/// stdlib that is not part of the delivered trees are outside this
/// model — the spec names that boundary rather than papering over it.
///
/// Fail-closed: an allowlisted entry that cannot be read is an AM-09
/// violation naming the path (the surface cannot be reconciled), not
/// a silently empty installed set.
pub fn installed_modules_from_trees(
    trees: &[&Path],
    script_path: &Path,
) -> Result<BTreeSet<String>, GuardViolation> {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for tree in trees {
        let meta = std::fs::metadata(tree).map_err(|e| {
            GuardViolation::new(
                "AM-09",
                KIND_FATAL,
                tree.display().to_string(),
                format!(
                    "delivered module tree '{}' cannot be read ({e}); import surface cannot be reconciled",
                    tree.display()
                ),
            )
        })?;
        if meta.is_dir() {
            roots.push(tree.to_path_buf());
            collect_package_roots(tree, &mut roots);
        }
        // A lone delivered file contributes no root of its own; its
        // directory becomes a root only via rule (b) or (a).
    }
    if let Some(parent) = script_path.parent() {
        if !parent.as_os_str().is_empty() {
            roots.push(parent.to_path_buf());
        }
    }
    roots.sort();
    roots.dedup();

    let mut installed = BTreeSet::new();
    for root in &roots {
        let Ok(rd) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let path = entry.path();
            if ft.is_file() {
                if path.extension().and_then(|x| x.to_str()) == Some("py") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        if stem != "__init__" && is_module_name(stem) {
                            installed.insert(stem.to_string());
                        }
                    }
                }
            } else if ft.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if is_module_name(&name) && path.join("__init__.py").is_file() {
                    installed.insert(name);
                }
            }
        }
    }
    Ok(installed)
}

/// AM-09 adapter — the full payload preflight for file-tree payloads:
/// derive the installed set from the delivered trees, then run the
/// canonical [`check_import_surface`] against the declared allowlist.
/// This is the single entry point a payload-admission consumer calls;
/// it refuses (naming the module) before execution, so a refused
/// payload can never surface as an in-run ImportError.
pub fn check_payload_import_surface(
    source: &str,
    allowlist: &BTreeSet<String>,
    trees: &[&Path],
    script_path: &Path,
) -> Result<(), Vec<GuardViolation>> {
    let installed = installed_modules_from_trees(trees, script_path)
        .map_err(|v| vec![v])?;
    check_import_surface(source, allowlist, &installed)
}

// ---------------------------------------------------------------------------
// AM-10 — typed state/memory contract usage check
// ---------------------------------------------------------------------------

/// One declared state operation in a composed workflow (AM-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateOp {
    Write,
    Read,
}

/// AM-10 — composition check of a workflow's declared state usage
/// against the memory capability's typed contract: on a *fresh*
/// store, a read before any write is rejected at composition when
/// the contract says `read_before_write = reject`. (Durability
/// semantics themselves are conformance-tested against the store;
/// see the lane receipt's fixture.)
pub fn check_state_usage(
    contract: &StateContract,
    usage: &[StateOp],
    fresh_store: bool,
) -> Result<(), GuardViolation> {
    if !fresh_store || contract.read_before_write != ReadBeforeWrite::Reject {
        return Ok(());
    }
    let mut written = false;
    for (i, op) in usage.iter().enumerate() {
        match op {
            StateOp::Write => written = true,
            StateOp::Read if !written => {
                return Err(GuardViolation::new(
                    "AM-10",
                    KIND_FATAL,
                    format!("state_usage[{i}]"),
                    "read before any write on a fresh store violates the declared state contract",
                ));
            }
            StateOp::Read => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AM-11 — consumption acknowledgement
// ---------------------------------------------------------------------------

/// AM-11 — the supplied-but-unconsumed field set: what the caller
/// sent that the callee's acknowledgement does not claim. An empty
/// result means every supplied field was consumed (or no fields were
/// supplied). Sorted for deterministic reporting.
pub fn unconsumed_fields(supplied: &Value, consumed: &[String]) -> Vec<String> {
    let Some(map) = supplied.as_object() else {
        return Vec::new();
    };
    let consumed: BTreeSet<&str> = consumed.iter().map(|s| s.as_str()).collect();
    map.keys()
        .filter(|k| !consumed.contains(k.as_str()))
        .cloned()
        .collect()
}

/// AM-11 — acknowledgement check over a tool result: when the op
/// requires acknowledgement, the result must be an object carrying a
/// `consumed_fields` array of strings, and every supplied input
/// field must appear in it. Any gap is a typed violation naming the
/// dropped field(s) — silent dropping becomes a visible outcome.
pub fn check_consumption(
    ann: Option<&ContractAnnotations>,
    op: &str,
    supplied: &Value,
    output: &Value,
) -> Result<(), Vec<GuardViolation>> {
    if !ann.is_some_and(|a| a.requires_ack) {
        return Ok(());
    }
    let consumed: Vec<String> = match output.get("consumed_fields").and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        None => {
            return Err(vec![GuardViolation::new(
                "AM-11",
                KIND_BAD_OUTPUT_VALUE,
                op,
                "op requires consumption acknowledgement but the result carries no consumed_fields array",
            )]);
        }
    };
    let dropped = unconsumed_fields(supplied, &consumed);
    if dropped.is_empty() {
        Ok(())
    } else {
        Err(dropped
            .iter()
            .map(|f| {
                GuardViolation::new(
                    "AM-11",
                    KIND_BAD_OUTPUT_VALUE,
                    format!("$.{f}"),
                    format!("input field '{f}' was supplied but not consumed by the tool"),
                )
            })
            .collect())
    }
}

// ---------------------------------------------------------------------------
// AM-12 — end-to-end argument preservation
// ---------------------------------------------------------------------------

/// AM-12 — argument-preservation diff: the argument names declared
/// at composition minus the names observed at the final invocation.
/// Any name in the result was dropped somewhere along the call
/// chain. Sorted for deterministic reporting.
pub fn dropped_arguments(declared: &Value, observed: &Value) -> Vec<String> {
    let (Some(d), Some(o)) = (declared.as_object(), observed.as_object()) else {
        return Vec::new();
    };
    d.keys().filter(|k| !o.contains_key(*k)).cloned().collect()
}

/// AM-12 — preservation check as a guard: a non-empty drop set is a
/// typed failure naming every dropped argument.
pub fn check_arg_preservation(
    declared: &Value,
    observed: &Value,
) -> Result<(), Vec<GuardViolation>> {
    let dropped = dropped_arguments(declared, observed);
    if dropped.is_empty() {
        Ok(())
    } else {
        Err(dropped
            .iter()
            .map(|f| {
                GuardViolation::new(
                    "AM-12",
                    KIND_BAD_INPUT_VALUE,
                    format!("$.{f}"),
                    format!("argument '{f}' was declared at composition but absent at the final invocation"),
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Availability, ContractAnnotations, StateContract, StateDurability};
    use serde_json::json;

    fn ann_with(f: impl Fn(&mut ContractAnnotations)) -> ContractAnnotations {
        let mut a = ContractAnnotations::default();
        f(&mut a);
        a
    }

    // -- AM-01: typed violations name field, expected, found ---------
    #[test]
    fn am01_typed_arg_violations() {
        let schema = json!({
            "type": "object",
            "required": ["count", "mode"],
            "properties": {
                "count": {"type": "integer"},
                "mode": {"type": "string"}
            }
        });
        let errs = check_args_typed(&schema, &json!({"count": "three"})).unwrap_err();
        assert!(errs.iter().any(|e| e.class_id == "AM-01"
            && e.field == "$.count"
            && e.message.contains("expected type integer, found string")));
        assert!(errs.iter().any(|e| e.field == "$.mode"));
        assert!(check_args_typed(&schema, &json!({"count": 3, "mode": "x"})).is_ok());
    }

    // -- AM-02: unimplemented refused, implemented/unknown pass ------
    #[test]
    fn am02_availability_preflight() {
        let un = ann_with(|a| a.availability = Some(Availability::Unimplemented));
        let e = preflight_availability(Some(&un), "bind_tools").unwrap_err();
        assert_eq!(e.class_id, "AM-02");
        assert_eq!(e.kind_name, KIND_CONTEXT_REQUIRED);
        let im = ann_with(|a| a.availability = Some(Availability::Implemented));
        assert!(preflight_availability(Some(&im), "bind_tools").is_ok());
        assert!(preflight_availability(None, "bind_tools").is_ok());
    }

    // -- AM-03: pin at N rejects removed symbol, pin at N-1 passes ---
    #[test]
    fn am03_surface_pin() {
        let mut reg = SurfaceRegistry::new();
        reg.register_surface("search", "1", ["query", "legacy_filter"]);
        reg.register_surface("search", "2", ["query"]);
        let errs = reg.check_pin("search", "2", &["query", "legacy_filter"]).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].message.contains("legacy_filter") || errs[0].field.contains("legacy_filter"));
        assert!(reg.check_pin("search", "1", &["query", "legacy_filter"]).is_ok());
        // Unregistered pin fails closed.
        assert!(reg.check_pin("search", "3", &["query"]).is_err());
    }

    // -- AM-06: the three acceptance compositions --------------------
    #[test]
    fn am06_execution_model_agreement() {
        use ExecutionModel::*;
        // (a) async tool under a sync consumer: rejected, named.
        let e = check_execution_model(Sync, Async, false).unwrap_err();
        assert_eq!(e.class_id, "AM-06");
        assert!(e.message.contains("mismatch"));
        // (b) streaming tool with no consumer: rejected, named.
        let e = check_execution_model(Streaming, Streaming, false).unwrap_err();
        assert!(e.message.contains("no declared consumer"));
        // (c) async under async: composes.
        assert!(check_execution_model(Async, Async, false).is_ok());
        // streaming under streaming with a consumer composes.
        assert!(check_execution_model(Streaming, Streaming, true).is_ok());
    }

    // -- AM-09: allowlisted / undeclared / absent ---------------------
    #[test]
    fn am09_import_surface() {
        let allow: BTreeSet<String> = ["json", "ghostlib"].iter().map(|s| s.to_string()).collect();
        let installed: BTreeSet<String> = ["json"].iter().map(|s| s.to_string()).collect();
        assert!(check_import_surface("import json\n", &allow, &installed).is_ok());
        let errs = check_import_surface("import os\n", &allow, &installed).unwrap_err();
        assert!(errs[0].message.contains("allowlist"));
        let errs = check_import_surface("from ghostlib import run\n", &allow, &installed).unwrap_err();
        assert!(errs[0].message.contains("absent"));
    }

    // -- AM-09 adapter: installed-set extraction from delivered trees --
    // Fixture tree:
    //   <base>/app/payload.py        (the payload script; app = root (b))
    //   <base>/app/helper.py         -> module "helper"
    //   <base>/app/pkg/__init__.py   -> package "pkg"
    //   <base>/app/pkg/inner.py      (NOT top-level: never counted)
    //   <base>/app/data/notes.py     (data/ has no __init__.py and is not
    //                                 a root: "notes"/"data" never counted)
    //   <base>/lib/site-packages/requests/__init__.py -> "requests" (root (c))
    //   <base>/lib/site-packages/yaml.py              -> "yaml"
    fn am09_fixture_tree(tag: &str) -> std::path::PathBuf {
        use std::fs;
        // Unique per test: the suite runs tests in parallel threads of
        // one process, so a shared fixture dir would race on cleanup.
        let base = std::env::temp_dir().join(format!(
            "am09-adapter-tree-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&base);
        for d in [
            "app/pkg",
            "app/data",
            "lib/site-packages/requests",
        ] {
            fs::create_dir_all(base.join(d)).unwrap();
        }
        for (p, body) in [
            ("app/payload.py", "import helper\n"),
            ("app/helper.py", ""),
            ("app/pkg/__init__.py", ""),
            ("app/pkg/inner.py", ""),
            ("app/data/notes.py", ""),
            ("lib/site-packages/requests/__init__.py", ""),
            ("lib/site-packages/yaml.py", ""),
        ] {
            fs::write(base.join(p), body).unwrap();
        }
        base
    }

    #[test]
    fn am09_installed_modules_from_trees() {
        let base = am09_fixture_tree("installed");
        let app = base.join("app");
        let lib = base.join("lib");
        let script = app.join("payload.py");
        let installed =
            installed_modules_from_trees(&[app.as_path(), lib.as_path()], &script).unwrap();
        let expected: BTreeSet<String> = ["helper", "payload", "pkg", "requests", "yaml"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(installed, expected);
        // Script-directory rule (b): helper is found via the script's own
        // directory even when the app tree is not itself an allowlist entry.
        let installed_lib_only =
            installed_modules_from_trees(&[lib.as_path()], &script).unwrap();
        assert!(installed_lib_only.contains("helper"));
        assert!(installed_lib_only.contains("requests"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn am09_payload_preflight_over_trees() {
        let base = am09_fixture_tree("preflight");
        let app = base.join("app");
        let lib = base.join("lib");
        let script = app.join("payload.py");
        let trees: Vec<&std::path::Path> = vec![app.as_path(), lib.as_path()];
        let allow: BTreeSet<String> = ["helper", "requests", "ghostlib"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // Allowlisted + installed: passes.
        assert!(check_payload_import_surface(
            "import helper\nimport requests\n",
            &allow,
            &trees,
            &script
        )
        .is_ok());
        // Undeclared import: refused naming the module + the allowlist.
        let errs = check_payload_import_surface("import os\n", &allow, &trees, &script)
            .unwrap_err();
        assert_eq!(errs[0].class_id, "AM-09");
        assert_eq!(errs[0].field, "os");
        assert!(errs[0].message.contains("allowlist"));
        // Allowlisted but absent from the delivered trees: refused
        // naming the absence — the in-run ImportError, pre-empted.
        let errs = check_payload_import_surface(
            "from ghostlib import run\n",
            &allow,
            &trees,
            &script,
        )
        .unwrap_err();
        assert_eq!(errs[0].field, "ghostlib");
        assert!(errs[0].message.contains("absent"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn am09_payload_preflight_unreadable_tree_fails_closed() {
        let missing = std::env::temp_dir().join("am09-adapter-no-such-tree");
        let script = missing.join("payload.py");
        let allow: BTreeSet<String> = ["json"].iter().map(|s| s.to_string()).collect();
        let errs = check_payload_import_surface(
            "import json\n",
            &allow,
            &[missing.as_path()],
            &script,
        )
        .unwrap_err();
        assert_eq!(errs[0].class_id, "AM-09");
        assert!(errs[0].message.contains("cannot be read"));
    }

    // -- AM-10: read-before-write on a fresh store --------------------
    #[test]
    fn am10_state_usage() {
        let c = StateContract {
            durability: StateDurability::Persistent,
            read_before_write: ReadBeforeWrite::Reject,
        };
        assert!(check_state_usage(&c, &[StateOp::Read], true).is_err());
        assert!(check_state_usage(&c, &[StateOp::Write, StateOp::Read], true).is_ok());
        // Not fresh: a read may legitimately see a prior session's write.
        assert!(check_state_usage(&c, &[StateOp::Read], false).is_ok());
    }

    // -- AM-11 / AM-12: diffs -----------------------------------------
    #[test]
    fn am11_unconsumed_and_am12_dropped() {
        let supplied = json!({"a": 1, "b": 2, "c": 3});
        assert_eq!(
            unconsumed_fields(&supplied, &["a".into(), "c".into()]),
            vec!["b".to_string()]
        );
        let observed = json!({"a": 1, "c": 3});
        assert_eq!(dropped_arguments(&supplied, &observed), vec!["b".to_string()]);
        assert!(check_arg_preservation(&supplied, &supplied).is_ok());
    }

    // -- AM-07: classification honours the declared policy ------------
    #[test]
    fn am07_empty_classification() {
        let typed = ann_with(|a| a.empty_result = Some(EmptyResultPolicy::TypedError));
        let v = classify_empty_result(Some(&typed), "ask", &Value::Null).unwrap();
        assert_eq!(v.kind_name, KIND_EMPTY_RESULT);
        assert!(classify_empty_result(Some(&typed), "ask", &json!("")).is_some());
        assert!(classify_empty_result(Some(&typed), "ask", &json!("ok")).is_none());
        assert!(classify_empty_result(None, "ask", &Value::Null).is_none());
    }
}
