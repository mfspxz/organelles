//! ref-guards — the Lucidota trusted decision kernel: deterministic enforcement
//! primitives for the eleven agent failure modes, absorbed as the smallest proven
//! implementations rather than frameworks. [`predicate`] JSON Logic gate + state diff
//! (json-logic-js, vendored MIT; assert-json-diff) · [`replay`] JSON Patch constraint log
//! (RFC 6902) · [`taint`] provenance containment (agent-context-containment) ·
//! [`invariant`] metamorphic invariance + shrinking (Metamorph) · [`progress`] bounded
//! attempts + stall abort (retry) · [`resource`] path policy + budgets (Landlock's role).
//! Doctrine: the primitives evaluate; they do not legislate. Every threshold, budget,
//! allowlist and predicate is caller-supplied data. No I/O, no clock (time is a
//! parameter), no randomness. Convergence modules from the Diogenes estate:
//! [`packet`] (authority, RFC-050), [`claims`] (claims + spine, RFC-000/020),
//! [`workflow`] (obligations, RFC-060), [`clarify`] (clarify-gate), [`records`]
//! (canon + proof-ledger + failclosed). Full mapping: KERNEL.md.
pub mod predicate;
pub mod replay;
pub mod taint;
pub mod invariant;
pub mod progress;
pub mod resource;
pub mod pipeline;
pub mod packet;
pub mod claims;
pub mod workflow;
pub mod clarify;
pub mod records;
