//! ConstraintReplay — RFC 6902 JSON Patch + ledger-style replay. Authoritative state is
//! base + ordered patch log; a failing `test` op proves drift instead of accepting it.
use serde_json::{json, Value};

/// SHA-256 (FIPS 180-4), compact in-crate implementation — one dependency total, by design.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h = [h[0].wrapping_add(a), h[1].wrapping_add(b), h[2].wrapping_add(c), h[3].wrapping_add(d), h[4].wrapping_add(e), h[5].wrapping_add(f), h[6].wrapping_add(g), h[7].wrapping_add(hh)];
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// Canonical JSON for hashing: object keys sorted recursively, so a digest depends on
/// content alone — never on map insertion order or serde_json's preserve_order feature
/// (a workspace-mate enabling it must not be able to change what a hash means).
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => { let mut ks: Vec<&String> = m.keys().collect(); ks.sort();
            format!("{{{}}}", ks.iter().map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_json(&m[*k]))).collect::<Vec<_>>().join(",")) }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        _ => v.to_string(),
    }
}
pub fn canonical_hash(v: &Value) -> String { sha256_hex(canonical_json(v).as_bytes()) }
fn unescape(s: &str) -> String { s.replace("~1", "/").replace("~0", "~") }
fn idx(part: &str) -> Result<usize, String> { part.parse::<usize>().map_err(|_| "bad index".to_string()) }
fn ptr(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() { return Ok(vec![]); }
    match path.strip_prefix('/') {
        Some(rest) => Ok(rest.split('/').map(unescape).collect()),
        None => Err(format!("invalid JSON pointer: {path}")),
    }
}
fn get<'a>(doc: &'a Value, path: &str) -> Result<&'a Value, String> {
    let mut cur = doc;
    for part in ptr(path)? {
        cur = match cur {
            Value::Object(m) => m.get(&part).ok_or_else(|| format!("no key {part}"))?,
            Value::Array(a) => a.get(idx(&part)?).ok_or_else(|| "index out of range".to_string())?,
            _ => return Err(format!("cannot descend at {part}")),
        };
    }
    Ok(cur)
}
fn parent_mut<'a>(doc: &'a mut Value, path: &str) -> Result<(&'a mut Value, String), String> {
    let parts = ptr(path)?;
    let (last, parents) = parts.split_last().ok_or("empty path")?;
    let mut cur = doc;
    for part in parents {
        cur = match cur {
            Value::Object(m) => m.get_mut(part).ok_or_else(|| format!("no key {part}"))?,
            Value::Array(a) => { let i = idx(part)?; a.get_mut(i).ok_or("index out of range")? }
            _ => return Err("cannot descend".into()),
        };
    }
    Ok((cur, last.clone()))
}
fn add(doc: &mut Value, path: &str, value: Value) -> Result<(), String> {
    if path.is_empty() { *doc = value; return Ok(()); }
    let (parent, last) = parent_mut(doc, path)?;
    match parent {
        Value::Object(m) => { m.insert(last, value); Ok(()) }
        Value::Array(a) => {
            if last == "-" { a.push(value); return Ok(()); }
            let i = idx(&last)?;
            if i > a.len() { return Err("index out of range".into()); }
            a.insert(i, value); Ok(())
        }
        _ => Err("add target is not a container".into()),
    }
}
fn remove(doc: &mut Value, path: &str) -> Result<Value, String> {
    let (parent, last) = parent_mut(doc, path)?;
    match parent {
        Value::Object(m) => m.remove(&last).ok_or_else(|| format!("no key {last}")),
        Value::Array(a) => { let i = idx(&last)?; if i >= a.len() { Err("index out of range".into()) } else { Ok(a.remove(i)) } }
        _ => Err("remove target is not a container".into()),
    }
}

/// Apply one RFC 6902 patch document atomically: on any error the document is unchanged.
pub fn apply_patch(doc: &mut Value, patch: &Value) -> Result<(), String> {
    let ops = patch.as_array().ok_or("patch must be an array")?;
    let mut work = doc.clone();
    for op in ops {
        let kind = op.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
        let path = op.get("path").and_then(|v| v.as_str()).ok_or("missing path")?;
        match kind {
            "add" => add(&mut work, path, op.get("value").cloned().ok_or("missing value")?)?,
            "remove" => { remove(&mut work, path)?; }
            "replace" => { let v = op.get("value").cloned().ok_or("missing value")?; if path.is_empty() { work = v; } else { get(&work, path)?; remove(&mut work, path)?; add(&mut work, path, v)?; } }
            "move" => { let from = op.get("from").and_then(|v| v.as_str()).ok_or("missing from")?; let v = remove(&mut work, from)?; add(&mut work, path, v)?; }
            "copy" => { let from = op.get("from").and_then(|v| v.as_str()).ok_or("missing from")?; let v = get(&work, from)?.clone(); add(&mut work, path, v)?; }
            "test" => { let want = op.get("value").unwrap_or(&Value::Null); if get(&work, path)? != want { return Err(format!("test failed at {path}")); } }
            other => return Err(format!("unknown op {other}")),
        }
    }
    *doc = work;
    Ok(())
}

/// A constraint state under version control: a base document and the patch log applied to it.
/// Maximum operations in one JSON Patch document (a data bound, not a policy preset).
pub const MAX_PATCH_OPS: usize = 4096;

#[derive(Default)]
pub struct ConstraintLog { pub base: Value, pub log: Vec<Value> }
impl ConstraintLog {
    pub fn new(base: Value) -> Self { Self { base, log: vec![] } }
    pub fn append(&mut self, patch: Value) -> Result<(), String> {
        let mut state = self.replay()?;
        Self::apply_checked(&mut state, &patch)?;
        self.log.push(patch);
        Ok(())
    }
    /// Reconstruct authoritative state by replaying the log. Snapshot patches are ENFORCED:
    /// `_from_sha256` must equal the hash of the state at that point, else a hard error.
    pub fn replay(&self) -> Result<Value, String> {
        let mut state = self.base.clone();
        for patch in &self.log { Self::apply_checked(&mut state, patch)?; }
        Ok(state)
    }
    fn apply_checked(state: &mut Value, patch: &Value) -> Result<(), String> {
        if let Some(ops) = patch.as_array() {
            // Work bound (P18 twin): a single patch carries at most MAX_PATCH_OPS
            // operations — a bounded source file must not amplify into unbounded replay.
            if ops.len() > MAX_PATCH_OPS { return Err(format!("patch too large: {} ops (max {MAX_PATCH_OPS})", ops.len())); }
            for op in ops {
                if let Some(tag) = op.get("_from_sha256").and_then(|v| v.as_str()) {
                    if canonical_hash(state) != tag {
                        return Err("snapshot base hash mismatch".into());
                    }
                }
            }
        }
        apply_patch(state, patch)
    }
    /// A compaction snapshot: replace the whole state, tagged with the replaced state's hash.
    pub fn snapshot_patch(from: &Value, to: &Value) -> Value {
        json!([{ "op": "replace", "path": "", "value": to, "_from_sha256": canonical_hash(from) }])
    }
}
