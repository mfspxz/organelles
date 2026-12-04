//! PredicateGate — JSON Logic evaluation (semantics ported from the vendored json-logic-js
//! logic.js, MIT) plus a state-diff verifier, hardened for an authorization boundary:
//! unknown operators and malformed expressions are ERRORS, never Null, so negating an
//! invalid expression can never authorize anything. Arithmetic is i128-exact; f64 only
//! for genuinely fractional operands. No input can panic it.
use serde_json::{json, Value};

pub type EvalResult = Result<Value, String>;

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(_) => true,
    }
}
fn num(v: &Value) -> f64 { v.as_f64().unwrap_or(f64::NAN) }
fn int(v: &Value) -> Option<i128> {
    match v { Value::Number(n) => n.as_i64().map(|x| x as i128).or_else(|| n.as_u64().map(|x| x as i128)), _ => None }
}
fn args(v: &Value) -> Vec<Value> { if let Value::Array(a) = v { a.clone() } else { vec![v.clone()] } }
fn var(data: &Value, path: &str) -> Value {
    if path.is_empty() { return data.clone(); }
    let mut cur = data;
    for part in path.split('.') {
        match cur {
            Value::Object(m) => cur = m.get(part).unwrap_or(&Value::Null),
            Value::Array(a) => cur = part.parse::<usize>().ok().and_then(|i| a.get(i)).unwrap_or(&Value::Null),
            _ => return Value::Null,
        }
    }
    cur.clone()
}
fn loose_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::String(s)) | (Value::String(s), Value::Number(x)) => {
            if let (Some(i), Ok(j)) = (int(&json!(x)), s.parse::<i128>()) { return i == j; }
            s.parse::<f64>().map(|y| x.as_f64() == Some(y)).unwrap_or(false)
        }
        (Value::Bool(x), Value::Number(y)) | (Value::Number(y), Value::Bool(x)) => (*x as i128) == int(&Value::Number(y.clone())).unwrap_or(i128::MIN),
        _ => a == b,
    }
}
fn cmp_ord<T: PartialOrd>(op: &str, x: T, y: T) -> bool { match op { ">" => x > y, ">=" => x >= y, "<" => x < y, _ => x <= y } }
fn cmp(op: &str, a: &Value, b: &Value) -> bool {
    if let (Value::String(x), Value::String(y)) = (a, b) { return cmp_ord(op, x, y); }
    if let (Some(x), Some(y)) = (int(a), int(b)) { return cmp_ord(op, x, y); }
    cmp_ord(op, num(a), num(b))
}
/// One fold for + - * % over any numeric type — i128 for integer operands (exact), f64
/// otherwise. Division is separate: upstream semantics are fractional, integer when whole.
fn fold<T>(op: &str, xs: &[T]) -> T
where T: Copy + std::iter::Sum + std::iter::Product + std::ops::Neg<Output = T> + std::ops::Sub<Output = T> + std::ops::Rem<Output = T> {
    match op {
        "+" => xs.iter().copied().sum(),
        "-" => if xs.len() == 1 { -xs[0] } else { xs[0] - xs[1] },
        "*" => xs.iter().copied().product(),
        _ => xs[0] % xs[1],
    }
}
/// Checked i128 fold: overflow is an Err, never a panic or a silent wrap.
fn fold_int(op: &str, xs: &[i128]) -> Option<i128> {
    match op {
        "+" => xs.iter().try_fold(0i128, |a, &b| a.checked_add(b)),
        "-" => if xs.len() == 1 { xs[0].checked_neg() } else { xs[0].checked_sub(xs[1]) },
        "*" => xs.iter().try_fold(1i128, |a, &b| a.checked_mul(b)),
        _ => xs[0].checked_rem(xs[1]),
    }
}
fn arith(op: &str, vals: &[Value]) -> EvalResult {
    if op == "/" {
        if num(&vals[1]) == 0.0 { return Err("division by zero".to_string()); }
        let q = num(&vals[0]) / num(&vals[1]);
        return Ok(if q.fract() == 0.0 && q.abs() < 9.0e18 { json!(q as i64) } else { json!(q) });
    }
    if !vals.is_empty() && vals.iter().all(|v| int(v).is_some()) {
        let xs: Vec<i128> = vals.iter().map(|v| int(v).unwrap()).collect();
        if op == "%" && xs[1] == 0 { return Err("modulo by zero".to_string()); }
        let r = fold_int(op, &xs).ok_or("integer overflow")?;
        return Ok(i64::try_from(r).map(|v| json!(v)).unwrap_or_else(|_| json!(r as f64)));
    }
    if op == "%" && num(&vals[1]) == 0.0 { return Err("modulo by zero".to_string()); }
    let r = fold(op, &vals.iter().map(num).collect::<Vec<f64>>());
    // Whole-valued float results normalize to integers (19.99 + 0.01 is 20, not 20.0).
    Ok(if r.fract() == 0.0 && r.abs() < 9.0e18 { json!(r as i64) } else { json!(r) })
}

/// Evaluate a JSON Logic expression against data. Single-key objects are operations;
/// anything else is a literal. Unknown operators return Err — fail closed, always.
pub fn eval(expr: &Value, data: &Value) -> EvalResult { eval_d(expr, data, 0, &std::cell::Cell::new(WORK_BUDGET)) }
/// Cumulative work budget (P17/P18): depth caps nesting, but a wide, shallow
/// expression — or a collection op over a huge array — amplifies work without
/// depth. Every node visit burns one unit; exhaustion is an Err, never a hang.
pub const WORK_BUDGET: u64 = 100_000;
/// Depth-capped evaluation: nesting past MAX_DEPTH is an Err, never a stack overflow.
/// 64 is calibrated with margin: eval_d frames are fat in debug builds, and a cap of
/// 128 sat within ~2x of a test thread's stack (proven by overflow, 2026-12-01).
pub const MAX_DEPTH: usize = 64;
fn eval_d(expr: &Value, data: &Value, depth: usize, fuel: &std::cell::Cell<u64>) -> EvalResult {
    if depth > MAX_DEPTH { return Err("max expression depth exceeded".into()); }
    if fuel.get() == 0 { return Err("work budget exhausted".into()); }
    fuel.set(fuel.get() - 1);
    let obj = match expr { Value::Object(m) if m.len() == 1 => m, _ => return Ok(expr.clone()) };
    let (op, raw) = obj.iter().next().unwrap();
    let a = args(raw);
    let arg = |i: usize| a.get(i).cloned().unwrap_or(Value::Null);
    let ev = |i: usize| eval_d(&arg(i), data, depth + 1, fuel);
    let arr = |i: usize| -> Result<Vec<Value>, String> { Ok(match ev(i)? { Value::Array(x) => x, _ => vec![] }) };
    let need = |n: usize| if a.len() >= n { Ok(()) } else { Err(format!("{op}: needs {n} argument(s)")) };
    Ok(match op.as_str() {
        "var" => { need(1)?; let owned = arg(0);
            let path = match &owned { Value::String(s) => s.clone(), Value::Number(n) => n.to_string(), _ => return Err("var: path must be a string or number".into()) };
            let v = var(data, &path); if v.is_null() && a.len() > 1 { ev(1)? } else { v } }
        "missing" => Value::Array(a.iter().map(|k| eval_d(k, data, depth + 1, fuel)).collect::<Result<Vec<_>, _>>()?.into_iter().filter(|k| var(data, k.as_str().unwrap_or("\0")).is_null()).map(|k| json!(k.as_str().unwrap_or(""))).collect()),
        "missing_some" => {
            need(2)?;
            // P14/P19/P13: the count must be a real count (never a silent 0), key
            // expressions evaluate at depth+1 (never a depth reset), and a non-array
            // key list is an error (never a silent empty array).
            let want = ev(0)?.as_u64().ok_or_else(|| "missing_some: count must be a non-negative integer".to_string())? as usize;
            let keys: Vec<Value> = match &arg(1) { Value::Array(x) => x.iter().map(|k| eval_d(k, data, depth + 1, fuel)).collect::<Result<Vec<_>, _>>()?, _ => return Err("missing_some: keys must be an array".into()) };
            let missing: Vec<Value> = keys.iter().filter(|k| var(data, k.as_str().unwrap_or("\0")).is_null()).cloned().collect();
            if keys.len() - missing.len() >= want { json!([]) } else { Value::Array(missing) }
        }
        "if" | "?:" => { let mut i = 0; let mut out = Value::Null; while i + 1 < a.len() { if truthy(&ev(i)?) { out = ev(i + 1)?; break; } i += 2; } if i + 1 >= a.len() && i < a.len() { out = ev(i)?; } out }
        "==" => json!(loose_eq(&ev(0)?, &ev(1)?)), "!=" => json!(!loose_eq(&ev(0)?, &ev(1)?)),
        "===" => json!(ev(0)? == ev(1)?), "!==" => json!(ev(0)? != ev(1)?),
        "!" | "not" => json!(!truthy(&ev(0)?)),
        "or" | "and" => { let want = op == "or"; let mut last = Value::Null; for i in 0..a.len() { last = ev(i)?; if truthy(&last) == want { break; } } last }
        ">" | ">=" | "<" | "<=" => { need(2)?;
            let mut ok = true; let mut prev = ev(0)?;
            for i in 1..a.len() { let cur = ev(i)?; ok = ok && cmp(op, &prev, &cur); prev = cur; }
            json!(ok) }
        "max" | "min" => { need(1)?;
            let vals: Vec<Value> = (0..a.len()).map(|i| ev(i)).collect::<Result<Vec<_>, _>>()?;
            vals.iter().reduce(|x, y| if cmp(if op == "max" { ">" } else { "<" }, y, x) { y } else { x }).unwrap().clone() }
        "+" | "-" | "*" | "/" | "%" => { need(if op == "/" || op == "%" { 2 } else { 1 })?; arith(op, &(0..a.len()).map(|i| ev(i)).collect::<Result<Vec<_>, _>>()?)? }
        "in" => { need(2)?; let (needle, hay) = (ev(0)?, ev(1)?);
            json!(match (&needle, &hay) {
                (Value::String(n), Value::String(h)) => h.contains(n.as_str()),
                (_, Value::Array(h)) => h.iter().any(|x| loose_eq(x, &needle)),
                _ => false,
            }) }
        "cat" => Value::String((0..a.len()).map(|i| ev(i)).collect::<Result<Vec<_>, _>>()?.iter().map(|v| match v { Value::String(s) => s.clone(), Value::Null => String::new(), v => v.to_string().trim_matches('"').to_string() }).collect::<Vec<_>>().join("")),
        "substr" => {
            need(2)?;
            let s = ev(0)?.as_str().unwrap_or("").chars().collect::<Vec<_>>();
            let start = ev(1)?.as_i64().unwrap_or(0);
            let from = if start < 0 { (s.len() as i64).saturating_add(start).max(0) as usize } else { start as usize };
            let len = if a.len() > 2 { ev(2)?.as_i64().unwrap_or(0) } else { s.len() as i64 };
            let take = if len < 0 { (s.len() as i64).saturating_sub(from as i64).saturating_add(len).max(0) as usize } else { len as usize };
            Value::String(s.iter().skip(from).take(take).collect())
        }
        "merge" => Value::Array((0..a.len()).map(|i| ev(i)).collect::<Result<Vec<_>, _>>()?.into_iter().flat_map(|v| match v { Value::Array(x) => x, v => vec![v] }).collect()),
        "all" | "some" | "none" => {
            need(2)?;
            let arr = arr(0)?;
            let res: Vec<bool> = arr.iter().map(|item| eval_d(&arg(1), item, depth + 1, fuel).map(|v| truthy(&v))).collect::<Result<Vec<_>, _>>()?;
            json!(match op.as_str() { "all" => !res.is_empty() && res.iter().all(|x| *x), "some" => res.iter().any(|x| *x), _ => !res.iter().any(|x| *x) })
        }
        "map" | "filter" => {
            need(2)?;
            let arr = arr(0)?;
            if op == "map" { Value::Array(arr.iter().map(|item| eval_d(&arg(1), item, depth + 1, fuel)).collect::<Result<Vec<_>, _>>()?) }
            else { let mut out = vec![]; for item in &arr { if truthy(&eval_d(&arg(1), item, depth + 1, fuel)?) { out.push(item.clone()); } } Value::Array(out) }
        }
        "reduce" => {
            need(3)?;
            let arr = arr(0)?;
            let mut acc = ev(2)?;
            for item in arr { acc = eval_d(&arg(1), &json!({"current": item, "accumulator": acc}), depth + 1, fuel)?; }
            acc
        }
        other => return Err(format!("unknown operator: {other}")),
    })
}

/// A completion predicate is satisfied only by observed state; an invalid one never is.
pub fn completion_satisfied(predicate: &Value, observed: &Value) -> bool {
    eval(predicate, observed).map(|v| truthy(&v)).unwrap_or(false)
}

#[derive(Debug, PartialEq)]
pub enum Diff { Missing(String), Extra(String), Changed(String, Value, Value) }

/// Structural diff of expected vs actual state: every divergence, as JSON-Pointer paths.
pub fn diff(expected: &Value, actual: &Value) -> Vec<Diff> {
    fn walk(e: &Value, a: &Value, path: String, out: &mut Vec<Diff>) {
        match (e, a) {
            (Value::Object(em), Value::Object(am)) => {
                let esc = |k: &str| k.replace('~', "~0").replace('/', "~1");
                for (k, v) in em { let p = format!("{path}/{}", esc(k)); match am.get(k) { None => out.push(Diff::Missing(p)), Some(av) => walk(v, av, p, out) } }
                for k in am.keys() { if !em.contains_key(k) { out.push(Diff::Extra(format!("{path}/{}", esc(k)))); } }
            }
            (Value::Array(ea), Value::Array(aa)) => {
                for (i, v) in ea.iter().enumerate() { let p = format!("{path}/{i}"); match aa.get(i) { None => out.push(Diff::Missing(p)), Some(av) => walk(v, av, p, out) } }
                for i in ea.len()..aa.len() { out.push(Diff::Extra(format!("{path}/{i}"))); }
            }
            _ => if e != a { out.push(Diff::Changed(path, e.clone(), a.clone())) },
        }
    }
    let mut out = vec![];
    walk(expected, actual, String::new(), &mut out);
    out
}
pub fn state_matches(expected: &Value, actual: &Value) -> bool { diff(expected, actual).is_empty() }
