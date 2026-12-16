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
  hash-chained per block:
  A_H = H(A_parent || block_hash || sorted record digests).
  No rule text, no presence list, no checkpoint. This is the part
  derivation cannot recover: exact attribution inside a
  duplicate-sequence group, and rejection outcomes/reasons for txs
  that never entered a block.
- Effect is three-valued: proven_effective (only with a witness;
  this node produces none, so it is never claimed here),
  present_entailed (identical unit text present in the derived
  record), present_effect_unknown. There is no inactive value:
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
- Labelled refusals, never partial data: deadline_exceeded,
  anchor_mismatch, authoritative_mismatch.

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
_cache: Dict[str, Any] = {"head": None, "record": None}
_stats = {"derivations": 0}


def _h(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def unit_id(rule_text: str) -> str:
    return hashlib.sha256(rule_text.strip().encode()).hexdigest()


_OUTPUT_ASSIGN = re.compile(r"\bo(\d+)\s*(?:\[[^\]]*\])?\s*=(?!=)")


def output_streams(rule_text: str) -> List[str]:
    """Output streams a unit assigns (o26, o27, ...), sorted, deduped.

    Syntactic only: sharing an output stream with a later unit makes
    partial displacement a *candidate*, never a proven replacement.
    """
    return sorted({f"o{n}" for n in _OUTPUT_ASSIGN.findall(rule_text or "")},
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
                """CREATE TABLE IF NOT EXISTS rule_anchor_v1 (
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
                """CREATE TABLE IF NOT EXISTS rule_anchor_blocks_v1 (
                    block_hash TEXT PRIMARY KEY,
                    block_number INTEGER NOT NULL,
                    prev_root TEXT NOT NULL,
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
    node-local index, never raises into the apply path."""
    try:
        conn = _conn()
        try:
            ensure_tables(conn)
            # A block's anchor may be written in two passes: accepted txs
            # at apply (chain_state hook), then miner-side rejected txs
            # that never entered the block (createblock disposition).
            # Merge with rows already anchored for this block instead of
            # overwriting the root with only the second pass's digests.
            existing_block = conn.execute(
                "SELECT prev_root FROM rule_anchor_blocks_v1 WHERE block_hash=?",
                (block_hash,),
            ).fetchone()
            if existing_block is not None:
                prev_root = existing_block["prev_root"]
            else:
                row = conn.execute(
                    "SELECT anchor_root FROM rule_anchor_blocks_v1 WHERE block_hash=?",
                    (parent_hash,),
                ).fetchone()
                prev_root = row["anchor_root"] if row else GENESIS_ROOT
            with conn:
                for r in records:
                    r = dict(r)
                    r["record_digest"] = _record_digest(r)
                    conn.execute(
                        """INSERT OR REPLACE INTO rule_anchor_v1
                           (block_hash, block_number, tx_hash, account, sequence,
                            unit_id, outcome, reason, record_digest)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (block_hash, block_number, r["tx_hash"], r["account"],
                         r.get("sequence"), r["unit_id"], r["outcome"],
                         r.get("reason"), r["record_digest"]),
                    )
                digests = [row["record_digest"] for row in conn.execute(
                    "SELECT record_digest FROM rule_anchor_v1 WHERE block_hash=?",
                    (block_hash,),
                ).fetchall()]
                root = _h(prev_root, block_hash, *sorted(digests))
                conn.execute(
                    """INSERT OR REPLACE INTO rule_anchor_blocks_v1
                       (block_hash, block_number, prev_root, anchor_root)
                       VALUES (?,?,?,?)""",
                    (block_hash, block_number, prev_root, root),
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
        for tx in getattr(block, "transactions", None) or []:
            text = rule_text_of(tx)
            if text is None:
                continue
            tx_hash = block_module.compute_tx_hash(tx)
            o = outcomes.get(tx.get("tx_id")) or outcomes.get(tx_hash)
            if o is not None:
                status = getattr(o, "status", "applied")
                outcome = "accepted" if status == "applied" else "rejected"
                reason = getattr(o, "reason", None)
            elif tx.get("tx_id") in accepted or not accepted:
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
    blocks = db.get_canonical_blocks_at_or_after_height(0)
    head = blocks[-1] if blocks else None
    coverage_root = GENESIS_ROOT
    units: Dict[str, Dict[str, Any]] = {}
    submissions: List[Dict[str, Any]] = []
    for b in blocks:
        if (time.monotonic() - started) * 1000 > deadline_ms:
            return {"status": "deadline_exceeded"}
        block_hash = b.get("block_hash") or ""
        block_units = []
        for tx in b.get("transactions") or []:
            text = rule_text_of(tx)
            if text is None:
                continue
            uid = unit_id(text)
            block_units.append(uid)
            submissions.append({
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

    # Anchor verification against the canonical path.
    anchor_root = GENESIS_ROOT
    anchor_records: List[Dict[str, Any]] = []
    canonical_hashes = [b.get("block_hash") for b in blocks]
    try:
        conn = _conn(read_only=True)
        try:
            have = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rule_anchor_v1'"
            ).fetchone()
            if have:
                for block_hash in canonical_hashes:
                    brow = conn.execute(
                        "SELECT * FROM rule_anchor_blocks_v1 WHERE block_hash=?",
                        (block_hash,),
                    ).fetchone()
                    if brow is None:
                        continue
                    if brow["prev_root"] != anchor_root and anchor_records:
                        return {"status": "anchor_mismatch",
                                "detail": "anchor chain break"}
                    rows = conn.execute(
                        "SELECT * FROM rule_anchor_v1 WHERE block_hash=?",
                        (block_hash,),
                    ).fetchall()
                    digests = []
                    for row in rows:
                        rec = dict(row)
                        if _record_digest(rec) != rec["record_digest"]:
                            return {"status": "anchor_mismatch",
                                    "detail": "record digest mismatch",
                                    "tx_hash": rec["tx_hash"]}
                        digests.append(rec["record_digest"])
                        anchor_records.append(rec)
                    expected = _h(brow["prev_root"], block_hash, *sorted(digests))
                    if expected != brow["anchor_root"]:
                        return {"status": "anchor_mismatch",
                                "detail": "anchor root mismatch",
                                "block_hash": block_hash}
                    anchor_root = brow["anchor_root"]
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

    unit_list = []
    for uid in sorted(units):
        e = units[uid]
        # Displacement is candidate-only: a later distinct unit assigning
        # a shared output stream may partially displace this one, but
        # derivation alone cannot prove replacement (the units may be
        # jointly satisfiable, or the later one may itself be rejected
        # by the engine). So the earlier unit stays present, its effect
        # drops to present_effect_unknown, and the candidate is named.
        # There is no inactive/replaced label without a witness.
        candidates = []
        for other_id, other in units.items():
            if other_id == uid or other["last_pos"] <= e["last_pos"]:
                continue
            shared = [o for o in e["outputs"] if o in other["outputs"]]
            if shared:
                candidates.append({
                    "candidate_unit_id": other_id,
                    "shared_outputs": shared,
                    "status": "candidate_only_unproven",
                })
        candidates.sort(key=lambda c: c["candidate_unit_id"])
        unit_list.append({
            "unit_id": uid,
            "rule_text": e["rule_text"],
            "accounts": sorted(e["accounts"]),
            "occurrences": e["occurrences"],
            "first_block": e["first_block"],
            "outputs": e["outputs"],
            "effect": ("present_effect_unknown" if candidates
                       else "present_entailed"),
            "displacement_candidates": candidates,
        })

    return {
        "status": "complete",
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


def get_active_rules(account: Optional[str] = None,
                     deadline_ms: int = DEFAULT_DEADLINE_MS) -> Dict[str, Any]:
    """Cached per canonical head; concurrent cold reads share one derivation."""
    head = db.get_canonical_head()
    head_hash = head.get("block_hash") if head else None
    with _lock:
        if _cache["head"] == head_hash and _cache["record"] is not None:
            record = _cache["record"]
        else:
            _stats["derivations"] += 1
            record = _derive(deadline_ms)
            if record.get("status") == "complete":
                _cache["head"] = head_hash
                _cache["record"] = record
    if record.get("status") != "complete":
        return {k: v for k, v in record.items() if not k.startswith("_")}
    out = {k: v for k, v in record.items() if not k.startswith("_")}
    if account:
        out["units"] = [u for u in out["units"] if account in u["accounts"]]
        out["anchor_records"] = [r for r in out["anchor_records"]
                                 if r["account"] == account]
    return out


def rule_outcome(tx_hash: str) -> Optional[Dict[str, Any]]:
    """Exact anchored outcome for one tx, or None if never anchored.

    Canonicality is resolved at query time: rows anchored against a
    block that a reorg has since displaced are ignored, so a fork-only
    verdict is never served as current. (Miner-rejected rows anchor
    against the canonical block that excluded the tx, so they resolve
    the same way.)
    """
    try:
        canonical = {
            b.get("block_hash")
            for b in db.get_canonical_blocks_at_or_after_height(0)
        }
        conn = _conn(read_only=True)
        try:
            have = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rule_anchor_v1'"
            ).fetchone()
            if not have:
                return None
            rows = conn.execute(
                "SELECT * FROM rule_anchor_v1 WHERE tx_hash=?", (tx_hash,)
            ).fetchall()
            row = next((r for r in rows if r["block_hash"] in canonical), None)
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


def reset_cache() -> None:
    with _lock:
        _cache["head"] = None
        _cache["record"] = None
