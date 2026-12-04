//! P1 evidence tool (Sun Eater priority 1): evaluate a compiled
//! predicates.json (mf compile output) with the kernel's own
//! JSON-Logic evaluator against conforming and violating inputs.
//! Usage: p1_predicate_check <predicates.json>
//! For each constraint: a `require` constraint HOLDS when its
//! predicate is truthy; a `forbid` constraint is VIOLATED when its
//! predicate is truthy (the consumer denies then — see mf's
//! predicate_for docs). Prints one line per check; exit 1 if any
//! expectation fails.
use serde_json::{json, Value};

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(_) => true,
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: p1_predicate_check <predicates.json>");
    let preds: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut fails = 0;
    for (id, c) in preds.as_object().unwrap() {
        let kind = c["kind"].as_str().unwrap();
        let target = c["target"].as_str().unwrap();
        let pred = &c["predicate"];
        // Conforming input: required fields present; forbidden absent.
        let conforming = json!({"state_digest":"aa","prev_digest":"bb","digest":"cc","clause_set":"dd"});
        // Violating input for THIS constraint: drop the required
        // field, or plant the forbidden one.
        let violating = if kind == "require" {
            let mut m = conforming.as_object().unwrap().clone();
            m.remove(target);
            Value::Object(m)
        } else {
            let mut m = conforming.as_object().unwrap().clone();
            m.insert(target.to_string(), json!("planted"));
            Value::Object(m)
        };
        let rc = ref_guards::predicate::eval(pred, &conforming);
        let rv = ref_guards::predicate::eval(pred, &violating);
        let (ok_c, ok_v) = match (rc, rv) {
            (Ok(a), Ok(b)) => {
                let (ta, tb) = (truthy(&a), truthy(&b));
                if kind == "require" { (ta, !tb) } else { (!ta, tb) }
            }
            (e1, e2) => {
                println!("{id} {kind} {target}: EVAL ERROR conforming={e1:?} violating={e2:?}");
                (false, false)
            }
        };
        println!("{id} {kind} {target}: conforming_ok={ok_c} violating_caught={ok_v}");
        if !(ok_c && ok_v) { fails += 1; }
    }
    println!("predicate checks failed: {fails}");
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
