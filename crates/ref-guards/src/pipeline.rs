//! The guards composed into an execution path: authorize + attest the instruction under
//! the host's root (tainted or foreign-minted content never reaches the work closure),
//! verify the packet is bound to this exact operation, check path/budget policy BEFORE
//! EVERY ATTEMPT, run the work under the progress guard, then verify completion against
//! state from an independent post-execution OBSERVER the worker cannot influence.
use crate::{packet::{self, ControlPacket, PacketKey}, predicate, progress::{Decision, ProgressGuard}, resource::{Op, ResourceGuard}, taint::{authorize, ActionClass, RootMint, Tainted}};
use serde_json::Value;

pub enum Outcome<T> { Done(T), Denied(String), Aborted(&'static str), Unverified(Vec<predicate::Diff>) }

pub fn execute<T>(
    instruction: &Tainted<String>,
    op: &Op,
    resources: &mut ResourceGuard,
    mut guard: ProgressGuard,
    root: &RootMint,
    packet: &ControlPacket,
    key: &PacketKey,
    now: u64,
    mut work: impl FnMut() -> (f64, Option<T>),
    completion: &Value,
    expected: &Value,
    observe: impl FnOnce() -> Value,
) -> Outcome<T> {
    // The action class is derived from the operation itself — a caller cannot classify
    // a write as a read, because the caller no longer supplies the classification.
    let action = op.class();
    if let Err(e) = authorize(instruction, action) { return Outcome::Denied(e); }
    if action != ActionClass::Read && !root.attest(instruction) {
        return Outcome::Denied("provenance does not attest under the host root".into());
    }
    // The packet must be valid NOW and bound to THIS operation: its sealed op_digest is
    // recomputed from its own action/effect and the actual op. Authority does not transfer.
    if let Err(e) = packet.verify(key, now) { return Outcome::Denied(format!("packet invalid: {e:?}")); }
    if packet.op_digest != packet::op_digest(&packet.action, packet.effect, op) {
        return Outcome::Denied("packet is not bound to this operation".into());
    }
    if !packet.effect.covers(op) { return Outcome::Denied("packet effect does not cover this operation".into()); }
    let value = loop {
        match guard.begin() { Decision::Continue => {}, Decision::Abort(why) => return Outcome::Aborted(why) }
        if let Err(e) = resources.check(op) { return Outcome::Denied(e); }
        let (progress, done) = work();
        if let Some(v) = done { break v; }
        match guard.record(progress) { Decision::Continue => {}, Decision::Abort(why) => return Outcome::Aborted(why) }
    };
    let observed = observe();
    if !predicate::completion_satisfied(completion, &observed) {
        return Outcome::Unverified(predicate::diff(expected, &observed));
    }
    let d = predicate::diff(expected, &observed);
    if d.is_empty() { Outcome::Done(value) } else { Outcome::Unverified(d) }
}
