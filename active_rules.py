"""Bounty 02 synthesis: clear view of active rules.

Derive-on-read for everything derivation can prove, plus a minimal
apply-time anchored record only for what it cannot.

- Presence/coverage are derived read-only from the canonical chain
  (blocks table, canonical path resolved at query time) in one pass,
  cached per canonical head, single-flight under concurrency. No
  presence sidecar, no checkpoint regime; rebuild is re-derivation;
  the read path writes 0 bytes.
- The anchor stores one small record per rule-bearing tx at apply
  time -- tx_hash, account, sequence, unit_id, outcome, reason --
  bound per block:
  A_H = H(parent_hash || block_hash || sorted record digests), and
  the served anchor_root folds per-block roots in canonical order
  (hash-chained at derive time). Stored parent_hash is checked
  against the canonical block's previous_hash, not just itself.
  The root binds the parent *hash*, not the parent root, so the
  miner-rejected merge pass rewriting a block's root can never break
  a child that anchored in between. It is an integrity check, not a
  commitment or proof: the digests are unkeyed and node-local, so it
  detects partial corruption / altered records, not an adversary
  with DB write access who recomputes the whole index.
  No rule text, no presence list, no checkpoint. This is the part
  derivation cannot recover: exact attribution inside a
  duplicate-sequence group, and rejection outcomes/reasons for txs
  that never entered a block.
- Effect is three-valued: proven_effective (only with a differential
  execution witness; this node produces none, so it is never claimed
  here), present_accepted (identical unit text present in the derived
  record with at least one accepted occurrence and no displacement
  candidate detected -- acceptance and presence only: logical
  entailment and continued evaluator effect are NOT proven, and the
  label deliberately does not claim them; a unit whose only
  occurrences were rejected drops to present_effect_unknown with an
  outcome_summary naming the rejected count),
  present_effect_unknown. There is no inactive value:
  absence of proof is never served as proof of absence. A later unit
  assigning a shared output stream makes partial displacement a
  candidate only (named, status candidate_only_unproven) and drops
  the earlier unit to present_effect_unknown -- never inactive or
  replaced without proof.
- Miner-side rejected rule txs (rejected while building a block,
  never in it) are anchored by createblock disposition once that
  block is canonical, merged into the block's anchor; a block that
  fails to persist anchors nothing. Only the mining node holds these
  verdicts, as with mempool_dropped.
- Labelled refusals, never silently partial data: deadline_exceeded,
  anchor_mismatch, authoritative_mismatch. A canonical block at or
  after the anchor watermark with rule txs but no anchor row (failed
  capture, crash after persist, reorg-path ingest) serves presence
  labelled anchor_incomplete with the missing blocks named -- never
  complete. Blocks before the watermark (committed before this index
  was activated on the node) are pre_anchor/legacy: counted in
  anchor_coverage, not listed as missing, their units'
  present_effect_unknown because attribution is genuinely absent --
  labelled, never fabricated. The watermark row is read
  independently of the anchor tables (dropping them after
  activation reads anchor_incomplete, not legacy); a lost watermark
  with anchors present is a labelled refusal, never an inferred
  boundary. Top-level attribution (none/partial/full) distinguishes
  a fully legacy complete from a fully anchored one. Complete and
  anchor_incomplete derivations cache per head, and every anchor
  write invalidates the cache, so a read racing the hook self-heals
  on the next read. Refusals are negative-cached per head+generation
  so queued readers share one failed derive: deadline_exceeded until
  the head or generation changes (the same chain will exceed again;
  a TTL would re-stall readers every expiry), short TTL only for
  mismatch refusals that can clear on their own.
- Scope, plainly: this view answers present / accepted / attributed
  with named displacement candidates. Effect is unknown by design
  wherever a candidate exists -- present_accepted is rare when many
  units share output streams (the payment case), and
  proven_effective needs an engine differential witness this branch
  does not build. It is not a view derived from what the engine
  actually runs; that remains the open scope question.
- Scaling limit, plainly: derive is O(chain) per new head (cold
  ~1.55 s at 10k blocks measured; extrapolating, the 5 s default
  deadline is reached near ~30k blocks, after which reads serve
  labelled deadline_exceeded, negative-cached, never partial).
  Incremental derive (only new blocks when head extends the cached
  head) is the follow-up; it is not implemented here.

Node-local index only: no consensus, wire, or engine changes. The
anchor tables are additive (SCHEMA_VERSION unchanged), mirroring
retractable_events: keyed by block hash, canonicality resolved at
query time, so a reorg needs no cleanup.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

import config
import db

logger = logging.getLogger(__name__)

GENESIS_ROOT = "0" * 64
DEFAULT_DEADLINE_MS = 5000

_lock = threading.Lock()
_anchor_lock = threading.Lock()
_cache: Dict[str, Any] = {"head": None, "record": None, "generation": -1}
# Cache generation, bumped by every anchor write. Invalidation is a
# counter bump under a lock held only for the increment -- never
# _lock, which a derive holds for its whole pass (up to the RPC
# deadline). The anchor hook runs in the block-commit path; it must
# not wait on RPC readers, and must not create a lock-order edge
# commit -> _lock while derive holds _lock -> db locks. A derive
# that raced a bump is neither cached nor served: the reader
# re-derives against the new anchor state.
_generation = 0
_generation_lock = threading.Lock()
# Negative cache for refusals, keyed by head + generation. Without
# it, every queued reader after a refusal re-derives serially under
# _lock -- N readers, N full O(chain) derives. deadline_exceeded is
# cached until head/generation changes: the same chain will exceed
# again, and a TTL expiry would make the next reader stall for the
# full deadline, repeatedly (roughly half of reads past the size
# limit). Mismatch refusals, which can clear when data is repaired,
# keep a short TTL. A new head or any anchor write (generation bump)
# invalidates either immediately.
REFUSAL_CACHE_TTL_S = 5.0
_refusal_cache: Dict[str, Any] = {
    "head": None, "generation": -1, "record": None, "expires": 0.0}
# Per-head canonical hash set for _is_canonical: built once per head
# via one recursive-CTE query, then O(1) membership instead of an
# O(depth) walk per gettxstatus poll. Capped: past the cap the walk
# is used (memory bound over speed).
_CANONICAL_SET_CAP = 200_000
_canonical_set_cache: Dict[str, Any] = {"head": None, "hashes": None}
_canonical_set_lock = threading.Lock()
_stats = {"derivations": 0}
# Earliest block this process attempted to anchor, recorded before
# any write: if the first watermark+anchor write fails entirely, the
# boundary is still known in-process and that block reads
# anchor_incomplete, never legacy. (Across a restart with the DB
# unwritable throughout, no trace can exist; that residue is
# indistinguishable from pre-hook history.)
_attempted_since: Optional[int] = None


def _h(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def unit_id(rule_text: str) -> str:
    return hashlib.sha256(rule_text.strip().encode()).hexdigest()


_OUTPUT_TOKEN = re.compile(r"\bo(\d+)\b")


def output_streams(rule_text: str) -> List[str]:
    """Output streams a unit mentions (o26, o27, ...), sorted, deduped.

    Syntactic only, and deliberately over-inclusive: Tau equality is
    symmetric, so `i1[t] = o26[t]` constrains o26 exactly as
    `o26[t] = i1[t]` does, and other syntactic forms may too. Any oN
    token counts. Over-inclusion only ever downgrades an earlier unit
    to present_effect_unknown with a named candidate -- the safe
    direction; it never proves displacement or replacement.
    """
    return sorted({f"o{n}" for n in _OUTPUT_TOKEN.findall(rule_text or "")},
                  key=lambda s: int(s[1:]))


def rule_text_of(tx: Any) -> Optional[str]:
    if not isinstance(tx, dict):
        return None
    ops = tx.get("operations")
    if isinstance(ops, dict):
        text = ops.get("0")
        if isinstance(text, str) and text.strip():
            return text
    return None


def _conn(read_only: bool = False) -> sqlite3.Connection:
    path = config.STRING_DB_PATH
    if read_only:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10.0)
    else:
        conn = sqlite3.connect(path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_tables(conn: Optional[sqlite3.Connection] = None) -> None:
    own = conn is None
    conn = conn or _conn()
    try:
        with conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS rule_anchor_v2 (
                    block_hash TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    tx_hash TEXT NOT NULL,
                    account TEXT NOT NULL,
                    sequence INTEGER,
                    unit_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    reason TEXT,
                    record_digest TEXT NOT NULL,
                    PRIMARY KEY (tx_hash, block_hash)
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS rule_anchor_meta_v2 (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS rule_anchor_blocks_v2 (
                    block_hash TEXT PRIMARY KEY,
                    block_number INTEGER NOT NULL,
                    parent_hash TEXT NOT NULL,
                    anchor_root TEXT NOT NULL
                )"""
            )
    finally:
        if own:
            conn.close()


def _record_digest(r: Dict[str, Any]) -> str:
    return _h(
        r["tx_hash"], r["account"], str(r.get("sequence")),
        r["unit_id"], r["outcome"], r.get("reason") or "",
    )


def record_outcomes(block_hash: str, block_number: int,
                    parent_hash: str, records: List[Dict[str, Any]]) -> Optional[str]:
    """Anchor one block's rule-tx outcomes at apply time. Best effort:
    node-local index, never raises into the apply path. Serialized on
    _anchor_lock so the two passes (accepted at apply, miner-rejected
    at createblock disposition) cannot interleave with another anchor
    write; in-process, a child block also cannot anchor mid-round
    because createblock and process_new_block both hold
    chain_state._chain_lock for the whole round."""
    global _attempted_since
    if _attempted_since is None or block_number < _attempted_since:
        _attempted_since = block_number
    try:
        _ensure_watermark(block_number)
    except Exception:
        logger.exception("active_rules: watermark capture failed")
    try:
        with _anchor_lock:
            return _record_outcomes_locked(block_hash, block_number,
                                           parent_hash, records)
    finally:
        # Any anchor-state change (watermark, records, merge pass)
        # invalidates the per-head cache: a read that raced the hook
        # may have cached anchor_incomplete for this head, and it
        # must self-heal on the next read, not at the next block.
        _invalidate_cache()


def _ensure_watermark(block_number: int) -> None:
    """Persist anchor activation height on first capture attempt.

    Set in its own transaction, before the anchor write, so a failed
    anchor write still leaves the watermark: that block then reads
    anchor_incomplete, not legacy. The boundary is the earliest
    block this process attempted (_attempted_since), so a first
    attempt whose watermark write failed does not move the boundary
    to the next block. If anchors already exist but the watermark
    row is absent, it is NOT recreated by inference (no
    MIN(block_number) guess): _derive refuses labelled until an
    operator restores it, unless this process knows the true
    boundary from its own attempts."""
    try:
        conn = _conn()
        try:
            ensure_tables(conn)
            with conn:
                row = conn.execute(
                    "SELECT value FROM rule_anchor_meta_v2"
                    " WHERE key='anchor_since_block'").fetchone()
                if row is None:
                    earliest = conn.execute(
                        "SELECT MIN(block_number) AS m"
                        " FROM rule_anchor_blocks_v2").fetchone()["m"]
                    if earliest is not None and (
                            _attempted_since is None
                            or _attempted_since > earliest):
                        return  # lost watermark: refuse, don't infer
                    since = block_number
                    if _attempted_since is not None:
                        since = min(since, _attempted_since)
                    conn.execute(
                        "INSERT OR IGNORE INTO rule_anchor_meta_v2"
                        " (key, value) VALUES ('anchor_since_block', ?)",
                        (str(since),))
        finally:
            conn.close()
    except Exception:
        logger.exception("active_rules: watermark capture failed")


def _record_outcomes_locked(block_hash: str, block_number: int,
                            parent_hash: str,
                            records: List[Dict[str, Any]]) -> Optional[str]:
    try:
        conn = _conn()
        try:
            ensure_tables(conn)
            # A block's anchor may be written in two passes: accepted txs
            # at apply (chain_state hook), then miner-side rejected txs
            # that never entered the block (createblock disposition).
            # Merge with rows already anchored for this block instead of
            # overwriting the root with only the second pass's digests.
            # The root binds parent_hash (not the parent root), so this
            # merge rewriting the root cannot break a child block that
            # anchored against the first pass.
            with conn:
                for r in records:
                    r = dict(r)
                    r["record_digest"] = _record_digest(r)
                    conn.execute(
                        """INSERT OR REPLACE INTO rule_anchor_v2
                           (block_hash, block_number, tx_hash, account, sequence,
                            unit_id, outcome, reason, record_digest)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (block_hash, block_number, r["tx_hash"], r["account"],
                         r.get("sequence"), r["unit_id"], r["outcome"],
                         r.get("reason"), r["record_digest"]),
                    )
                digests = [row["record_digest"] for row in conn.execute(
                    "SELECT record_digest FROM rule_anchor_v2 WHERE block_hash=?",
                    (block_hash,),
                ).fetchall()]
                root = _h(parent_hash, block_hash, *sorted(digests))
                conn.execute(
                    """INSERT OR REPLACE INTO rule_anchor_blocks_v2
                       (block_hash, block_number, parent_hash, anchor_root)
                       VALUES (?,?,?,?)""",
                    (block_hash, block_number, parent_hash, root),
                )
            return root
        finally:
            conn.close()
    except Exception:
        logger.exception("active_rules: anchor capture failed for %s", block_hash)
        return None


def record_block(block: Any, apply_result: Any) -> Optional[str]:
    """Apply-path hook: anchor outcomes for rule-bearing txs in `block`.

    Outcomes come from the engine's ApplyBlockResult; txs with no
    outcome entry but present in the committed block are 'applied'.
    """
    try:
        import block as block_module

        outcomes = {}
        for o in getattr(apply_result, "outcomes", None) or []:
            outcomes[getattr(o, "tx_id", None)] = o
        accepted = set(getattr(apply_result, "accepted_tx_ids", []) or [])
        records = []
        for index, tx in enumerate(
                getattr(block, "transactions", None) or []):
            text = rule_text_of(tx)
            if text is None:
                continue
            tx_hash = block_module.compute_tx_hash(tx)
            # The engine keys outcomes by tx_receipt_key: the tx's
            # tx_id when it carries one, else its index in the block.
            # Persisted block bodies carry no tx_id (createblock keeps
            # the synthetic id out of the body), so an imported block's
            # outcomes are index-keyed; looking up only tx_id/tx_hash
            # misses every one and anchors imported rule txs rejected.
            receipt_key = tx.get("tx_id") or str(index)
            o = (outcomes.get(receipt_key) or outcomes.get(tx_hash))
            if o is not None:
                status = getattr(o, "status", "applied")
                outcome = "accepted" if status == "applied" else "rejected"
                reason = getattr(o, "reason", None)
            elif receipt_key in accepted or tx_hash in accepted \
                    or not accepted:
                outcome, reason = "accepted", None
            else:
                outcome, reason = "rejected", None
            records.append({
                "tx_hash": tx_hash,
                "account": str(tx.get("sender_pubkey") or ""),
                "sequence": tx.get("sequence_number"),
                "unit_id": unit_id(text),
                "outcome": outcome,
                "reason": reason,
            })
        return record_outcomes(
            block.block_hash, block.header.block_number,
            block.header.previous_hash, records,
        )
    except Exception:
        logger.exception("active_rules: record_block failed")
        return None


def record_miner_rejected(block_hash: str, block_number: int,
                          parent_hash: str, txs: List[Dict[str, Any]],
                          rejected_details: Dict[str, Any],
                          rejected_ids: Optional[List[str]] = None) -> Optional[str]:
    """Anchor rule txs the miner rejected while building `block_hash`.

    These txs never entered the block, so the apply hook in chain_state
    cannot see them; only the mining node knows the verdict, exactly as
    with mempool_dropped. Call only after the block is canonical (the
    verdict is relative to that parent state). `rejected_details` maps
    tx_id -> (reason, detail) as createblock builds it; tx_id is the
    mempool tx hash, which is the hash gettxstatus looks up. Merges
    into the block's anchor alongside the accepted records.
    """
    try:
        records = []
        for tx in txs or []:
            if not isinstance(tx, dict):
                continue
            tx_id = tx.get("tx_id")
            if tx_id not in (rejected_details or {}) \
                    and tx_id not in (rejected_ids or []):
                continue
            text = rule_text_of(tx)
            if text is None:
                continue
            detail = (rejected_details or {}).get(tx_id)
            reason = detail[0] if isinstance(detail, (tuple, list)) else detail
            records.append({
                "tx_hash": tx_id,
                "account": str(tx.get("sender_pubkey") or ""),
                "sequence": tx.get("sequence_number"),
                "unit_id": unit_id(text),
                "outcome": "rejected",
                "reason": reason,
            })
        if not records:
            return None
        return record_outcomes(block_hash, block_number, parent_hash, records)
    except Exception:
        logger.exception("active_rules: record_miner_rejected failed")
        return None


def _derive(deadline_ms: int) -> Dict[str, Any]:
    """One read-only pass over the canonical chain + anchor tables."""
    started = time.monotonic()
    import block as block_module

    blocks = db.get_canonical_blocks_at_or_after_height(0)
    head = blocks[-1] if blocks else None
    coverage_root = GENESIS_ROOT
    units: Dict[str, Dict[str, Any]] = {}
    submissions: List[Dict[str, Any]] = []
    rule_txs_by_block: Dict[str, List[str]] = {}
    block_meta: Dict[str, Dict[str, Any]] = {}
    for b in blocks:
        if (time.monotonic() - started) * 1000 > deadline_ms:
            return {"status": "deadline_exceeded"}
        block_hash = b.get("block_hash") or ""
        block_units = []
        block_rule_txs = []
        for tx in b.get("transactions") or []:
            text = rule_text_of(tx)
            if text is None:
                continue
            uid = unit_id(text)
            block_units.append(uid)
            block_rule_txs.append(block_module.compute_tx_hash(tx))
            submissions.append({
                "tx_hash": block_module.compute_tx_hash(tx),
                "account": str(tx.get("sender_pubkey") or ""),
                "sequence": tx.get("sequence_number"),
                "unit_id": uid,
                "block_hash": block_hash,
                "block_number": b.get("header", {}).get("block_number")
                if isinstance(b.get("header"), dict) else b.get("block_number"),
            })
            entry = units.setdefault(uid, {
                "unit_id": uid,
                "rule_text": text.strip(),
                "first_block": block_hash,
                "accounts": set(),
                "occurrences": 0,
                "outputs": output_streams(text),
                "last_pos": -1,
            })
            entry["accounts"].add(str(tx.get("sender_pubkey") or ""))
            entry["occurrences"] += 1
            entry["last_pos"] = len(submissions) - 1
        coverage_root = _h(coverage_root, block_hash, *sorted(block_units))
        header = b.get("header") if isinstance(b.get("header"), dict) else {}
        block_meta[block_hash] = {
            "block_number": header.get("block_number", b.get("block_number")),
            "previous_hash": header.get(
                "previous_hash", b.get("previous_hash")),
        }
        if block_rule_txs:
            rule_txs_by_block[block_hash] = block_rule_txs

    # Anchor verification against the canonical path. Integrity check
    # only (unkeyed, node-local): detects altered/partially-corrupt
    # records, not a DB-write adversary who recomputes the index.
    anchor_root = GENESIS_ROOT
    anchor_records: List[Dict[str, Any]] = []
    missing_anchor_blocks: List[str] = []
    pre_anchor_blocks = 0
    anchor_since_block: Optional[int] = None
    canonical_hashes = [b.get("block_hash") for b in blocks]
    try:
        conn = _conn(read_only=True)
        try:
            def _has_table(name):
                return conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table'"
                    " AND name=?", (name,)).fetchone() is not None
            # Meta row is read independently of the anchor tables:
            # dropping/restoring anchor tables after activation must
            # not read as a fully legacy chain.
            if _has_table("rule_anchor_meta_v2"):
                row = conn.execute(
                    "SELECT value FROM rule_anchor_meta_v2"
                    " WHERE key='anchor_since_block'").fetchone()
                if row is not None:
                    anchor_since_block = int(row["value"])
            anchored = {}
            have_anchor = _has_table("rule_anchor_v2") and \
                _has_table("rule_anchor_blocks_v2")
            anchor_rows_exist = False
            if have_anchor:
                anchor_rows_exist = conn.execute(
                    "SELECT 1 FROM rule_anchor_blocks_v2 LIMIT 1"
                ).fetchone() is not None
            if anchor_since_block is None and anchor_rows_exist:
                # Watermark lost while anchors exist: refuse labelled
                # rather than inferring the boundary from
                # MIN(block_number).
                return {"status": "anchor_mismatch",
                        "detail": "anchor watermark missing while"
                                  " anchor rows exist"}
            if anchor_since_block is None and _attempted_since is not None:
                # First capture attempt(s) failed before any write
                # landed; boundary known in-process.
                anchor_since_block = _attempted_since
            if have_anchor:
                # Batch fetch: two queries total, not two per block.
                anchor_block_rows = {
                    r["block_hash"]: r for r in conn.execute(
                        "SELECT * FROM rule_anchor_blocks_v2").fetchall()}
                records_by_block: Dict[str, List[Any]] = {}
                for r in conn.execute(
                        "SELECT * FROM rule_anchor_v2").fetchall():
                    records_by_block.setdefault(r["block_hash"], []).append(r)
                for block_hash in canonical_hashes:
                    brow = anchor_block_rows.get(block_hash)
                    if brow is None:
                        continue
                    if brow["parent_hash"] != block_meta.get(
                            block_hash, {}).get("previous_hash"):
                        return {"status": "anchor_mismatch",
                                "detail": "anchor parent_hash does not"
                                          " match canonical previous_hash",
                                "block_hash": block_hash}
                    rows = records_by_block.get(block_hash, [])
                    digests = []
                    for row in rows:
                        rec = dict(row)
                        if _record_digest(rec) != rec["record_digest"]:
                            return {"status": "anchor_mismatch",
                                    "detail": "record digest mismatch",
                                    "tx_hash": rec["tx_hash"]}
                        digests.append(rec["record_digest"])
                        anchor_records.append(rec)
                    expected = _h(brow["parent_hash"], block_hash,
                                  *sorted(digests))
                    if expected != brow["anchor_root"]:
                        return {"status": "anchor_mismatch",
                                "detail": "anchor root mismatch",
                                "block_hash": block_hash}
                    anchored[block_hash] = {r["tx_hash"] for r in rows}
                    anchor_root = _h(anchor_root, block_hash,
                                     brow["anchor_root"])
            for block_hash, tx_hashes in rule_txs_by_block.items():
                covered = anchored.get(block_hash, set())
                if set(tx_hashes).issubset(covered):
                    continue
                number = block_meta.get(block_hash, {}).get("block_number")
                if anchor_since_block is None or (
                        number is not None and number < anchor_since_block):
                    pre_anchor_blocks += 1
                else:
                    missing_anchor_blocks.append(block_hash)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"status": "authoritative_mismatch", "detail": str(exc)}

    # Attribution: exact from anchor; derive-only ambiguity is named.
    by_tx = {r["tx_hash"]: r for r in anchor_records}
    groups: Dict[Any, int] = {}
    for s in submissions:
        key = (s["account"], s["sequence"], s["unit_id"])
        groups[key] = groups.get(key, 0) + 1

    # Per-unit outcome summary from the anchor: presence alone does
    # not entail effect for a unit whose only occurrences were
    # rejected.
    outcomes_by_unit: Dict[str, Dict[str, int]] = {}
    for sub in submissions:
        summary = outcomes_by_unit.setdefault(
            sub["unit_id"], {"accepted": 0, "rejected": 0, "unknown": 0})
        rec = by_tx.get(sub["tx_hash"])
        if rec is None:
            summary["unknown"] += 1
        elif rec["outcome"] == "accepted":
            summary["accepted"] += 1
        else:
            summary["rejected"] += 1

    # Displacement candidates via a per-stream index of eligible
    # (not rejected-only) units sorted by last position: the nearest
    # later unit per shared stream is named. Naming every later
    # stream-sharing unit is O(units^2) output when many units share
    # a stream (the common payment case); the nearest candidate per
    # stream is what justifies present_effect_unknown, and the list
    # is explicitly not exhaustive.
    import bisect
    eligible_by_stream: Dict[str, List[Any]] = {}
    for other_id, other in units.items():
        other_summary = outcomes_by_unit.get(other_id, {})
        if other_summary.get("accepted", 0) == 0 \
                and other_summary.get("unknown", 0) == 0:
            continue  # rejected-only: cannot displace anything
        for stream in other["outputs"]:
            eligible_by_stream.setdefault(stream, []).append(
                (other["last_pos"], other_id))
    for entries in eligible_by_stream.values():
        entries.sort()

    unit_list = []
    for uid in sorted(units):
        e = units[uid]
        summary = outcomes_by_unit.get(
            uid, {"accepted": 0, "rejected": 0, "unknown": 0})
        # Displacement is candidate-only: a later distinct unit sharing
        # an output-stream token may partially displace this one, but
        # derivation alone cannot prove replacement (the units may be
        # jointly satisfiable, or the later one may itself be rejected
        # by the engine -- a rejected-only later unit is not even a
        # candidate). So the earlier unit stays present, its effect
        # drops to present_effect_unknown, and the candidate is named.
        # There is no inactive/replaced label without a witness.
        by_candidate: Dict[str, List[str]] = {}
        for stream in e["outputs"]:
            entries = eligible_by_stream.get(stream, [])
            idx = bisect.bisect_right(entries, (e["last_pos"], uid))
            # Skip self if it is the nearest (same unit, later
            # occurrence already counted in last_pos, so normally
            # impossible; kept for safety).
            while idx < len(entries) and entries[idx][1] == uid:
                idx += 1
            if idx < len(entries):
                by_candidate.setdefault(entries[idx][1], []).append(stream)
        candidates = [{
            "candidate_unit_id": cid,
            "shared_outputs": sorted(shared),
            "status": "candidate_only_unproven",
        } for cid, shared in by_candidate.items()]
        candidates.sort(key=lambda c: c["candidate_unit_id"])
        # present_accepted: accepted occurrence present and no
        # displacement candidate detected. Acceptance/presence only --
        # not entailment, not proven evaluator effect.
        accepted_no_candidate = summary["accepted"] > 0 and not candidates
        unit_list.append({
            "unit_id": uid,
            "rule_text": e["rule_text"],
            "accounts": sorted(e["accounts"]),
            "occurrences": e["occurrences"],
            "first_block": e["first_block"],
            "outputs": e["outputs"],
            "effect": ("present_accepted" if accepted_no_candidate
                       else "present_effect_unknown"),
            "outcome_summary": summary,
            "displacement_candidates": candidates,
            # Nearest later candidate per shared stream only --
            # explicitly not every later stream-sharing unit.
            "candidates_exhaustive": False,
        })

    total_rule_txs = sum(len(v) for v in rule_txs_by_block.values())
    covered_rule_txs = sum(
        1 for sub in submissions if sub["tx_hash"] in by_tx)
    if total_rule_txs == 0 or covered_rule_txs == total_rule_txs:
        attribution = "full"
    elif covered_rule_txs == 0:
        attribution = "none"
    else:
        attribution = "partial"
    return {
        "status": ("anchor_incomplete" if missing_anchor_blocks
                   else "complete"),
        # Attribution coverage, distinct from status: a fully legacy
        # chain serves status complete with attribution "none".
        "attribution": attribution,
        "missing_anchor_blocks": missing_anchor_blocks,
        "anchor_coverage": {
            "anchor_since_block": anchor_since_block,
            "pre_anchor_blocks": pre_anchor_blocks,
        },
        "head_hash": head.get("block_hash") if head else None,
        "head_number": (head.get("header", {}).get("block_number")
                        if head and isinstance(head.get("header"), dict)
                        else (head.get("block_number") if head else None)),
        "coverage_root": coverage_root,
        "anchor_root": anchor_root,
        "units": unit_list,
        "anchor_records": [
            {k: r[k] for k in ("tx_hash", "account", "sequence", "unit_id",
                               "outcome", "reason", "block_hash", "block_number")}
            for r in anchor_records
        ],
        "duplicate_groups": sum(1 for v in groups.values() if v > 1),
        "_by_tx": by_tx,
    }


def _current_generation() -> int:
    with _generation_lock:
        return _generation


def get_active_rules(account: Optional[str] = None,
                     deadline_ms: int = DEFAULT_DEADLINE_MS) -> Dict[str, Any]:
    """Cached per canonical head; concurrent cold reads share one derivation."""
    head = db.get_canonical_head()
    head_hash = head.get("block_hash") if head else None
    record = None
    # Bounded retry: each pass that raced an anchor write re-derives.
    # Anchor writes are per-block, so this terminates immediately in
    # practice; the bound only guards pathological write churn, in
    # which case the last derivation is served uncached.
    for _attempt in range(5):
        generation = _current_generation()
        with _lock:
            if _cache["head"] == head_hash \
                    and _cache["generation"] == generation \
                    and _cache["record"] is not None:
                record = _cache["record"]
                break
            if _refusal_cache["head"] == head_hash \
                    and _refusal_cache["generation"] == generation \
                    and _refusal_cache["record"] is not None \
                    and (_refusal_cache["record"].get("status")
                         == "deadline_exceeded"
                         or time.monotonic() < _refusal_cache["expires"]):
                record = _refusal_cache["record"]
                break
            _stats["derivations"] += 1
            record = _derive(deadline_ms)
            if _current_generation() != generation:
                continue  # raced an anchor write: stale, re-derive
            # Cache stable derivations (complete and
            # anchor_incomplete alike) per head: concurrent reads
            # share one derivation even on an upgraded node.
            # Refusals go in the negative cache (head+generation)
            # so queued readers share one failed derive instead of
            # re-deriving serially; a new head or anchor write
            # invalidates immediately. deadline_exceeded has no TTL
            # (see _refusal_cache note); mismatches expire shortly.
            if record.get("status") in ("complete", "anchor_incomplete"):
                _cache["head"] = head_hash
                _cache["record"] = record
                _cache["generation"] = generation
            else:
                _refusal_cache["head"] = head_hash
                _refusal_cache["generation"] = generation
                _refusal_cache["record"] = record
                _refusal_cache["expires"] = (
                    float("inf")
                    if record.get("status") == "deadline_exceeded"
                    else time.monotonic() + REFUSAL_CACHE_TTL_S)
            break
    if record.get("status") not in ("complete", "anchor_incomplete"):
        return {k: v for k, v in record.items() if not k.startswith("_")}
    out = {k: v for k, v in record.items() if not k.startswith("_")}
    if account:
        out["units"] = [u for u in out["units"] if account in u["accounts"]]
        out["anchor_records"] = [r for r in out["anchor_records"]
                                 if r["account"] == account]
    return out


def _is_canonical(conn: sqlite3.Connection, block_hash: str,
                  block_number: int) -> bool:
    """Canonicality of one block via indexed walk from the head.

    One recursive-CTE query over blocks.previous_hash (block_hash is
    the PK), stopping at the target height -- O(depth) indexed rows
    inside SQLite, no block JSON parsed, no whole-chain load. This
    is the gettxstatus polling path; it must stay cheap at any
    chain length.
    """
    row = conn.execute(
        "SELECT value FROM chain_state WHERE key='canonical_head_hash'"
    ).fetchone()
    if row is None or not row[0]:
        return False
    head_hash = row[0]
    if head_hash == block_hash:
        return True
    row = conn.execute(
        "SELECT value FROM chain_state WHERE key='canonical_head_number'"
    ).fetchone()
    head_number = None
    if row is not None:
        try:
            head_number = int(row[0])
        except (TypeError, ValueError):
            head_number = None
    if head_number is None:
        row = conn.execute(
            "SELECT block_number FROM blocks WHERE block_hash=?",
            (head_hash,)).fetchone()
        if row is None:
            return False
        head_number = row[0]
    if head_number < block_number:
        return False
    # Per-head canonical hash set: one recursive-CTE build per head,
    # then O(1) membership for every poll against that head. Schema
    # verified against db.py: blocks.previous_hash (indexed),
    # chain_state canonical_head_hash / canonical_head_number -- the
    # same fields db.get_canonical_confirmation walks; agreement
    # with that function is tested on a multi-fork fixture.
    if head_number <= _CANONICAL_SET_CAP:
        with _canonical_set_lock:
            if _canonical_set_cache["head"] != head_hash:
                rows = conn.execute(
                    """WITH RECURSIVE walk(hash, num) AS (
                           SELECT ?, ?
                           UNION ALL
                           SELECT b.previous_hash, w.num - 1
                           FROM blocks b JOIN walk w
                             ON b.block_hash = w.hash
                           WHERE w.num > 0
                       )
                       SELECT hash FROM walk""",
                    (head_hash, head_number),
                ).fetchall()
                _canonical_set_cache["head"] = head_hash
                _canonical_set_cache["hashes"] = {r[0] for r in rows}
            return block_hash in _canonical_set_cache["hashes"]
    row = conn.execute(
        """WITH RECURSIVE walk(hash, num) AS (
               SELECT ?, ?
               UNION ALL
               SELECT b.previous_hash, w.num - 1
               FROM blocks b JOIN walk w ON b.block_hash = w.hash
               WHERE w.num > ?
           )
           SELECT hash FROM walk WHERE num = ?""",
        (head_hash, head_number, block_number, block_number),
    ).fetchone()
    return row is not None and row[0] == block_hash


def rule_outcome(tx_hash: str) -> Optional[Dict[str, Any]]:
    """Exact anchored outcome for one tx, or None if never anchored.

    Canonicality is resolved at query time: rows anchored against a
    block that a reorg has since displaced are ignored, so a fork-only
    verdict is never served as current. (Miner-rejected rows anchor
    against the canonical block that excluded the tx, so they resolve
    the same way.) Indexed lookup only (rule_anchor_v2 PK starts with
    tx_hash; canonicality via _is_canonical) -- no whole-chain load,
    so gettxstatus polling does not amplify with chain length.
    """
    try:
        conn = _conn(read_only=True)
        try:
            have = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rule_anchor_v2'"
            ).fetchone()
            if not have:
                return None
            rows = conn.execute(
                "SELECT * FROM rule_anchor_v2 WHERE tx_hash=?", (tx_hash,)
            ).fetchall()
            row = next(
                (r for r in rows
                 if _is_canonical(conn, r["block_hash"], r["block_number"])),
                None)
            if row is None:
                return None
            rec = dict(row)
            if _record_digest(rec) != rec["record_digest"]:
                return {"status": "anchor_mismatch", "tx_hash": tx_hash}
            return {
                "tx_hash": rec["tx_hash"],
                "account": rec["account"],
                "sequence": rec["sequence"],
                "unit_id": rec["unit_id"],
                "outcome": rec["outcome"],
                "reason": rec["reason"],
                "block_hash": rec["block_hash"],
                "block_number": rec["block_number"],
            }
        finally:
            conn.close()
    except sqlite3.Error:
        logger.exception("active_rules: rule_outcome failed")
        return None


def verify_served(served_unit_ids: List[str]) -> bool:
    """Omission cell: a served set missing a committed unit must not verify."""
    record = get_active_rules()
    if record.get("status") != "complete":
        return False
    committed = {u["unit_id"] for u in record["units"]}
    return committed.issubset(set(served_unit_ids))


def _invalidate_cache() -> None:
    """Bump the cache generation. Commit-path safe: takes only the
    generation lock, held for the increment, never _lock (which a
    derive holds for its whole pass). Stale cache entries are
    ignored by generation mismatch; in-flight derivations detect
    the bump and re-derive rather than caching or serving stale. """
    global _generation
    with _generation_lock:
        _generation += 1


def reset_cache() -> None:
    """Test/reset hook: cache plus in-process watermark floor."""
    global _attempted_since
    _invalidate_cache()
    _attempted_since = None
    _refusal_cache.update(
        {"head": None, "generation": -1, "record": None, "expires": 0.0})
    with _canonical_set_lock:
        _canonical_set_cache.update({"head": None, "hashes": None})
