//! Publication-fence digest index (Sun Eater — external-review
//! follow-up, DOOMSDAY order 2026-12-02).
//!
//! The chain is the truth; this module is a **rebuildable indexed
//! projection** of it. [`ReceiptSink::seen`] /
//! [`ReceiptSink::seen_many`] (in `receipts.rs`) answer "has this
//! operation-identity digest been seen by the publication fence?"
//! from a SQLite sidecar whose `fence_digests` table is keyed by the
//! digest itself (a PRIMARY KEY — the unique index), instead of
//! re-reading and re-scanning the whole PL chain per lookup the way
//! [`ReceiptSink::publication_state_by_identity`] does. Deleting the
//! sidecar loses nothing: it is rebuilt from the chain on the next
//! lookup, exactly like the `receipts.json` export view.
//!
//! Binding discipline (the reviewer's condition): the projection is
//! bound to a **verified ledger head**. A rebuild reads the chain
//! once, requires PL's own verification (`ReceiptSink::verify`) to
//! pass over it, and records the head hash + record count it
//! indexed. A lookup first compares the ledger file's current head
//! mark (size + mtime + last record's hash — an O(tail) stat/read,
//! not a parse) against the bound mark; on any mismatch it rebuilds
//! before answering. `seen` informs; it does not authorize — the
//! dispatcher's fence still classifies from the chain itself.
//!
//! The organelle at the bottom is ordinary host-op registration
//! (the same shape as `pl`'s own organelle surface): it exists so
//! `surface_mcp::generate_tools` projects the two ops for agent
//! callers. It is a byproduct of registration, not a layer —
//! in-process callers call `ReceiptSink::seen` directly and never
//! touch it.

use crate::receipts::{ReceiptError, ReceiptSink, KIND_PUBLICATION_INTENT};
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use rusqlite::{params, params_from_iter, Connection, OpenFlags};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Projection builder stamp recorded in the index meta. Matches
/// guardwire-graph's crate version (kept literal: this crate is
/// also compiled rustc-direct, where CARGO_PKG_VERSION is unset).
const BUILDER: &str = "guardwire-fence-index v1.0.0";

/// Digests bound per prepared statement in `seen_many` (SQLite's
/// variable limit is 32766 in the bundled build; stay well under).
const BULK_CHUNK: usize = 9_999;

/// The ledger file's head mark: everything a lookup needs to decide
/// whether the projection still describes the chain, obtainable
/// without parsing the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadMark {
    head: Option<String>,
    size: u64,
    mtime_nanos: String,
}

/// The fence digest index over one sink's chain.
pub struct FenceIndex {
    ledger_path: PathBuf,
    db_path: PathBuf,
}

impl FenceIndex {
    /// The index sidecar for the chain at `ledger_path`:
    /// `<ledger>.fence-index.sqlite`, next to the chain it projects.
    pub fn for_ledger(ledger_path: &Path) -> FenceIndex {
        let mut os = ledger_path.as_os_str().to_owned();
        os.push(".fence-index.sqlite");
        FenceIndex {
            ledger_path: ledger_path.to_path_buf(),
            db_path: PathBuf::from(os),
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Has the fence seen `digest` (an operation-identity digest, the
    /// same digest `publication_state_by_identity` matches on)?
    /// Answered by a prepared point query against the digest index
    /// after reconciling the projection to the verified head.
    pub fn seen(&self, sink: &ReceiptSink, digest: &str) -> Result<bool, ReceiptError> {
        self.ensure_fresh(sink)?;
        let conn = self.open_read()?;
        let mut stmt = conn
            .prepare("SELECT 1 FROM fence_digests WHERE digest = ?1 LIMIT 1")
            .map_err(px)?;
        stmt.exists(params![digest]).map_err(px)
    }

    /// The subset of `digests` the fence has seen, answered set-based:
    /// one prepared statement per chunk joins the queried set (a
    /// VALUES list) against the digest index — never a per-digest
    /// query loop.
    pub fn seen_many(
        &self,
        sink: &ReceiptSink,
        digests: &[&str],
    ) -> Result<BTreeSet<String>, ReceiptError> {
        self.ensure_fresh(sink)?;
        let mut out = BTreeSet::new();
        if digests.is_empty() {
            return Ok(out);
        }
        let conn = self.open_read()?;
        for chunk in digests.chunks(BULK_CHUNK) {
            let placeholders = vec!["(?)"; chunk.len()].join(",");
            let sql = format!(
                "WITH q(digest) AS (VALUES {placeholders}) \
                 SELECT f.digest FROM fence_digests AS f JOIN q ON q.digest = f.digest"
            );
            let mut stmt = conn.prepare(&sql).map_err(px)?;
            let rows = stmt
                .query_map(params_from_iter(chunk.iter()), |r| r.get::<_, String>(0))
                .map_err(px)?;
            for row in rows {
                out.insert(row.map_err(px)?);
            }
        }
        Ok(out)
    }

    /// The head the projection is currently bound to:
    /// `(head hash, record count)` recorded at the last rebuild.
    pub fn bound(&self) -> Result<(Option<String>, usize), ReceiptError> {
        let conn = self.open_read()?;
        Ok((meta_get(&conn, "head")?, {
            meta_get(&conn, "count")?
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0)
        }))
    }

    /// EXPLAIN QUERY PLAN lines for the single-digest lookup
    /// (diagnostics + the lane's index evidence).
    pub fn explain_seen(&self) -> Result<Vec<String>, ReceiptError> {
        let conn = self.open_read()?;
        explain(
            &conn,
            "EXPLAIN QUERY PLAN SELECT 1 FROM fence_digests WHERE digest = ?1 LIMIT 1",
            params!["x"],
        )
    }

    /// EXPLAIN QUERY PLAN lines for the bulk lookup at `n` digests.
    pub fn explain_seen_many(&self, n: usize) -> Result<Vec<String>, ReceiptError> {
        let conn = self.open_read()?;
        let placeholders = vec!["(?)"; n.max(1)].join(",");
        let sql = format!(
            "EXPLAIN QUERY PLAN WITH q(digest) AS (VALUES {placeholders}) \
             SELECT f.digest FROM fence_digests AS f JOIN q ON q.digest = f.digest"
        );
        let filler: Vec<&str> = vec!["x"; n.max(1)];
        explain(&conn, &sql, params_from_iter(filler.iter()))
    }

    // -- freshness / rebuild -------------------------------------------

    fn open_read(&self) -> Result<Connection, ReceiptError> {
        Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(px)
    }

    /// The chain's current head mark, or `None` when it cannot be
    /// determined cheaply (missing/unreadable tail) — callers treat
    /// `None` as "not fresh" and let the rebuild path surface the
    /// chain's real error through PL's strict reader.
    fn current_mark(&self) -> Option<HeadMark> {
        let md = match std::fs::metadata(&self.ledger_path) {
            Ok(md) => md,
            // A missing ledger file IS the empty chain (PL's strict
            // reader returns zero records for it) — its mark is the
            // empty mark, not an unknown.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some(HeadMark {
                    head: None,
                    size: 0,
                    mtime_nanos: String::new(),
                });
            }
            Err(_) => return None,
        };
        let mtime_nanos = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().to_string())
            .unwrap_or_default();
        if md.len() == 0 {
            return Some(HeadMark {
                head: None,
                size: 0,
                mtime_nanos,
            });
        }
        let head = self.last_line_hash()?;
        Some(HeadMark {
            head: Some(head),
            size: md.len(),
            mtime_nanos,
        })
    }

    /// The `hash` field of the ledger's last record, read from the
    /// file tail (records are one JSON object per line, newline
    /// terminated — PL's on-disk format). Reads backwards in growing
    /// windows; never parses more than the final record.
    fn last_line_hash(&self) -> Option<String> {
        let mut f = std::fs::File::open(&self.ledger_path).ok()?;
        let len = f.metadata().ok()?.len();
        if len == 0 {
            return None;
        }
        let mut window: u64 = 65_536;
        loop {
            let take = window.min(len);
            let mut buf = vec![0u8; take as usize];
            f.seek(SeekFrom::Start(len - take)).ok()?;
            f.read_exact(&mut buf).ok()?;
            // The final byte is the terminating newline; the last
            // record is the line that ends there.
            let body = if buf.last() == Some(&b'\n') {
                &buf[..buf.len() - 1]
            } else {
                &buf[..]
            };
            match body.iter().rposition(|b| *b == b'\n') {
                Some(pos) => {
                    let line = &body[pos + 1..];
                    let v: Value = serde_json::from_slice(line).ok()?;
                    return v
                        .get("hash")
                        .and_then(|h| h.as_str())
                        .map(|s| s.to_string());
                }
                None => {
                    if take == len {
                        // Whole file is one line: it IS the last record.
                        let v: Value = serde_json::from_slice(body).ok()?;
                        return v
                            .get("hash")
                            .and_then(|h| h.as_str())
                            .map(|s| s.to_string());
                    }
                    window = window.saturating_mul(4);
                }
            }
        }
    }

    fn bound_mark(&self) -> Option<HeadMark> {
        if !self.db_path.exists() {
            return None;
        }
        let conn = self.open_read().ok()?;
        // The empty chain's head is stored as "" (meta values are
        // non-null text); read it back as None.
        let head = meta_get(&conn, "head").ok()?.filter(|s| !s.is_empty());
        let size: u64 = meta_get(&conn, "size").ok()??.parse().ok()?;
        let mtime_nanos = meta_get(&conn, "mtime_nanos").ok()??;
        Some(HeadMark {
            head,
            size,
            mtime_nanos,
        })
    }

    fn is_fresh(&self) -> bool {
        match (self.current_mark(), self.bound_mark()) {
            (Some(cur), Some(bound)) => cur == bound,
            _ => false,
        }
    }

    /// Reconcile the projection to the chain's verified head,
    /// rebuilding when the bound mark no longer matches. Bounded
    /// retries against a chain that is actively being appended to;
    /// a chain that will not sit still surfaces as an error rather
    /// than a stale answer.
    fn ensure_fresh(&self, sink: &ReceiptSink) -> Result<(), ReceiptError> {
        let mut last_err: Option<ReceiptError> = None;
        for _ in 0..3 {
            if self.is_fresh() {
                return Ok(());
            }
            match self.rebuild(sink) {
                Ok(()) => {
                    if self.is_fresh() {
                        return Ok(());
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ReceiptError::Projection(
                "fence index could not reconcile to the ledger head after 3 attempts".into(),
            )
        }))
    }

    /// Rebuild the projection from the chain and bind it to the
    /// verified head. The digest set is projected from ONE strict
    /// read of the chain; PL's own verification must pass, and the
    /// head/count of two further reads must agree with that read —
    /// any disagreement means the chain moved mid-rebuild and the
    /// caller retries. The new database is written to a temp file
    /// and renamed over the old one, so readers never see a partial
    /// projection.
    fn rebuild(&self, sink: &ReceiptSink) -> Result<(), ReceiptError> {
        let entries = sink.entries()?;
        // The head we bind must be a VERIFIED head: chain hashes +
        // §56 re-admission over the whole chain, PL's own audit path.
        sink.verify()?;
        let (head, count) = sink.head()?;
        let read_head = entries
            .last()
            .and_then(|e| e.get("hash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if count != entries.len() || head != read_head {
            return Err(ReceiptError::Projection(format!(
                "chain moved during fence-index rebuild (read {} records, head now {} at {}) — retry",
                entries.len(),
                head.as_deref().unwrap_or("none"),
                count
            )));
        }
        let mark = self.current_mark().ok_or_else(|| {
            ReceiptError::Projection("cannot read ledger head mark for fence index".into())
        })?;
        if mark.head != head {
            return Err(ReceiptError::Projection(
                "chain moved during fence-index rebuild (tail hash changed) — retry".into(),
            ));
        }

        let mut digests = BTreeSet::new();
        for e in &entries {
            if e.get("kind").and_then(|v| v.as_str()) == Some(KIND_PUBLICATION_INTENT) {
                if let Some(d) = e.get("op_identity").and_then(|v| v.as_str()) {
                    digests.insert(d.to_string());
                }
            }
        }

        let mut tmp_os = self.db_path.as_os_str().to_owned();
        tmp_os.push(format!(".tmp-{}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let _ = std::fs::remove_file(&tmp_path);
        {
            let mut conn = Connection::open(&tmp_path).map_err(px)?;
            conn.execute_batch(
                "CREATE TABLE fence_digests (digest TEXT PRIMARY KEY);
                 CREATE TABLE fence_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            )
            .map_err(px)?;
            let tx = conn.transaction().map_err(px)?;
            {
                let mut stmt = tx
                    .prepare("INSERT OR IGNORE INTO fence_digests (digest) VALUES (?1)")
                    .map_err(px)?;
                for d in &digests {
                    stmt.execute(params![d]).map_err(px)?;
                }
            }
            {
                let mut stmt = tx
                    .prepare("INSERT INTO fence_meta (key, value) VALUES (?1, ?2)")
                    .map_err(px)?;
                let rows: [(&str, String); 6] = [
                    ("head", head.clone().unwrap_or_default()),
                    ("count", count.to_string()),
                    ("size", mark.size.to_string()),
                    ("mtime_nanos", mark.mtime_nanos.clone()),
                    ("digests", digests.len().to_string()),
                    ("builder", BUILDER.to_string()),
                ];
                for (k, v) in rows {
                    stmt.execute(params![k, v]).map_err(px)?;
                }
            }
            tx.commit().map_err(px)?;
        }
        std::fs::rename(&tmp_path, &self.db_path).map_err(|e| {
            ReceiptError::Projection(format!("fence index rename into place: {e}"))
        })?;
        Ok(())
    }
}

fn px(e: rusqlite::Error) -> ReceiptError {
    ReceiptError::Projection(format!("fence index: {e}"))
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<String>, ReceiptError> {
    let mut stmt = conn
        .prepare("SELECT value FROM fence_meta WHERE key = ?1")
        .map_err(px)?;
    let mut rows = stmt.query(params![key]).map_err(px)?;
    match rows.next().map_err(px)? {
        Some(r) => Ok(Some(r.get(0).map_err(px)?)),
        None => Ok(None),
    }
}

fn explain<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<String>, ReceiptError> {
    let mut stmt = conn.prepare(sql).map_err(px)?;
    let rows = stmt
        .query_map(params, |r| r.get::<_, String>(3))
        .map_err(px)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(px)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Organelle surface — ordinary host-op registration (byproduct).
// ---------------------------------------------------------------------------

/// The publication-fence organelle: codon `pf`. A thin registration
/// of the store's own functions — it holds only the ledger path
/// (host configuration, like the sink's) and delegates every call
/// to `ReceiptSink::seen` / `seen_many`. Read-only; the projection
/// sidecar it maintains is a cache, not the store of record.
pub struct PublicationFence {
    manifest: OrganelleManifest,
    ledger_path: PathBuf,
}

pub fn manifest() -> OrganelleManifest {
    let ro = |op: &str, desc: &str, schema: Value| Contract {
        op: op.to_string(),
        description: desc.to_string(),
        input_schema: schema,
        mutation_class: Some(MutationClass::ReadOnly),
        required_capability: None,
    };
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "publication-fence".to_string(),
        codon: "pf".to_string(),
        version: "1.0.0".to_string(),
        description: "publication-fence digest lookup over the composition's Proof Ledger chain: seen / seen_many answered from a rebuildable SQLite digest index bound to the verified ledger head (the chain scan lives in guardwire-graph's ReceiptSink; this surface registers its functions)".to_string(),
        contracts: vec![
            ro(
                "seen",
                "has the publication fence seen this operation-identity digest? (indexed lookup over the PL chain's publication intents, reconciled to the verified head)",
                json!({"type": "object",
                       "properties": {"digest": {"type": "string"}},
                       "required": ["digest"]}),
            ),
            ro(
                "seen_many",
                "which of these operation-identity digests has the publication fence seen? (one set-based pass over the digest index)",
                json!({"type": "object",
                       "properties": {"digests": {"type": "array", "items": {"type": "string"}}},
                       "required": ["digests"]}),
            ),
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate, // verdicts ride on a rebuildable cache of a file-backed chain
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

/// The fence organelle bound to the chain at `ledger_path` — the
/// same host-configured path the composition's `ReceiptSink` owns.
pub fn organelle(ledger_path: impl Into<PathBuf>) -> Arc<dyn Organelle> {
    Arc::new(PublicationFence {
        manifest: manifest(),
        ledger_path: ledger_path.into(),
    })
}

impl Organelle for PublicationFence {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        let sink = ReceiptSink::new(self.ledger_path.clone());
        let index = FenceIndex::for_ledger(&self.ledger_path);
        let failed = |e: ReceiptError| OrganelleError::failed(format!("fence lookup: {e}"));
        match op {
            "seen" => {
                let digest = input
                    .get("digest")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| OrganelleError::failed("missing required input: digest"))?;
                let seen = sink.seen(digest).map_err(failed)?;
                let (head, count) = index.bound().map_err(failed)?;
                Ok(json!({
                    "digest": digest,
                    "seen": seen,
                    "bound_head": head,
                    "bound_count": count,
                }))
            }
            "seen_many" => {
                let arr = input
                    .get("digests")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| OrganelleError::failed("missing required input: digests"))?;
                let mut digests: Vec<&str> = Vec::with_capacity(arr.len());
                for v in arr {
                    let s = v.as_str().ok_or_else(|| {
                        OrganelleError::failed("digests must be an array of strings")
                    })?;
                    digests.push(s);
                }
                let seen = sink.seen_many(&digests).map_err(failed)?;
                let (head, count) = index.bound().map_err(failed)?;
                Ok(json!({
                    "seen": seen.into_iter().collect::<Vec<_>>(),
                    "bound_head": head,
                    "bound_count": count,
                }))
            }
            other => Err(OrganelleError::failed(format!("unknown op {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ref_guards::packet::{AuthorityClass, Effect, PacketKey};

    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_ledger(name: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "guardwire-fence-{}-{name}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.jsonl")
    }

    fn minted_packet() -> ref_guards::packet::ControlPacket {
        let key = PacketKey::from_secret(&[3u8; 32]);
        let grant = key
            .issue_grant("worker", AuthorityClass::Operator, 300, 1_000)
            .unwrap();
        ref_guards::packet::ControlPacket::mint(
            &key,
            &grant,
            "graph",
            "write",
            Effect::ReceiptWrite,
            AuthorityClass::Operator,
            &"cd".repeat(32),
            None,
            Some(300),
            1_000,
        )
        .unwrap()
    }

    /// A sink whose chain carries one publication intent per digest
    /// in `digests` (run ids run-0, run-1, ...).
    fn sink_with_digests(name: &str, digests: &[String]) -> ReceiptSink {
        let sink = ReceiptSink::new(temp_ledger(name));
        let packet = minted_packet();
        for (i, d) in digests.iter().enumerate() {
            sink.record_publication_intent(
                &format!("run-{i}"),
                "worker",
                "merge",
                &packet,
                None,
                None,
                "test",
                Some(d),
                None,
            )
            .unwrap();
        }
        sink
    }

    fn digest(i: usize) -> String {
        format!("{i:064x}")
    }

    #[test]
    fn seen_hit_and_miss_direct() {
        let ds: Vec<String> = (0..8).map(digest).collect();
        let sink = sink_with_digests("hit-miss", &ds);
        // Direct in-process calls — no host, no grant, no transport.
        assert!(sink.seen(&ds[3]).unwrap());
        assert!(sink.seen(&ds[0]).unwrap());
        assert!(!sink.seen(&digest(999)).unwrap());
        assert!(!sink.seen("not-a-digest").unwrap());
    }

    #[test]
    fn seen_on_empty_chain_is_false() {
        let sink = ReceiptSink::new(temp_ledger("empty"));
        assert!(!sink.seen(&digest(0)).unwrap());
        assert!(sink.seen_many(&[&digest(0)]).unwrap().is_empty());
    }

    #[test]
    fn seen_many_matches_256_singles() {
        let present: Vec<String> = (0..128).map(digest).collect();
        let sink = sink_with_digests("bulk", &present);
        let mut query: Vec<String> = present.clone();
        query.extend((128..256).map(digest));
        let refs: Vec<&str> = query.iter().map(|s| s.as_str()).collect();
        let bulk = sink.seen_many(&refs).unwrap();
        let singles: BTreeSet<String> = query
            .iter()
            .filter(|d| sink.seen(d).unwrap())
            .cloned()
            .collect();
        assert_eq!(bulk, singles);
        assert_eq!(bulk.len(), 128);
        assert_eq!(bulk, present.iter().cloned().collect::<BTreeSet<_>>());
    }

    #[test]
    fn stale_projection_reconciles_before_answering() {
        let ds: Vec<String> = (0..4).map(digest).collect();
        let sink = sink_with_digests("stale", &ds);
        assert!(sink.seen(&ds[0]).unwrap()); // builds the projection
        // Append a new intent AFTER the projection was built: the
        // next lookup must reconcile to the moved head, not answer
        // from the stale index.
        let packet = minted_packet();
        let late = digest(77);
        sink.record_publication_intent(
            "run-late", "worker", "merge", &packet, None, None, "test", Some(&late), None,
        )
        .unwrap();
        assert!(sink.seen(&late).unwrap());
    }

    #[test]
    fn deleted_sidecar_rebuilds_with_same_answers() {
        let ds: Vec<String> = (0..6).map(digest).collect();
        let sink = sink_with_digests("rebuild", &ds);
        assert!(sink.seen(&ds[2]).unwrap());
        let index = FenceIndex::for_ledger(sink.path());
        std::fs::remove_file(index.db_path()).unwrap();
        assert!(sink.seen(&ds[2]).unwrap());
        assert!(!sink.seen(&digest(1234)).unwrap());
    }

    #[test]
    fn query_plans_use_the_digest_index() {
        let ds: Vec<String> = (0..16).map(digest).collect();
        let sink = sink_with_digests("explain", &ds);
        assert!(sink.seen(&ds[0]).unwrap());
        let index = FenceIndex::for_ledger(sink.path());
        let single = index.explain_seen().unwrap().join("\n");
        assert!(
            single.contains("SEARCH") && single.contains("fence_digests"),
            "single plan: {single}"
        );
        assert!(!single.contains("SCAN fence_digests"), "single plan: {single}");
        let bulk = index.explain_seen_many(256).unwrap().join("\n");
        assert!(
            bulk.contains("SEARCH") && bulk.contains("fence_digests"),
            "bulk plan: {bulk}"
        );
        assert!(!bulk.contains("SCAN fence_digests"), "bulk plan: {bulk}");
    }

    #[test]
    fn seen_agrees_with_the_chain_scan() {
        // The index must never disagree with the authoritative scan
        // it projects: for every digest, seen(d) == the chain holds
        // an intent with op_identity d (checked via reconciliation).
        let ds: Vec<String> = (0..10).map(digest).collect();
        let sink = sink_with_digests("agree", &ds);
        let recon = sink.publication_reconciliation().unwrap();
        for d in ds.iter().chain(std::iter::once(&digest(555))) {
            let scan_says = recon
                .intents
                .iter()
                .any(|i| i.op_identity.as_deref() == Some(d.as_str()));
            assert_eq!(sink.seen(d).unwrap(), scan_says, "digest {d}");
        }
    }
}
