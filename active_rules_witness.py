"""Bounty 02 path-B evidence: differential effect witness + journal integrity.

Two surfaces the synthesis view (active_rules.py) deliberately does not
claim on its own:

1. Differential witness. `proven_effective` is claimed for a policy part
   only when removing exactly that part flips at least one probe transfer
   from blocked to allowed on the same evaluator, with every other part
   held fixed. With nested caps only the tightest part flips
   unconditionally; a peeling pass then removes the proven binding
   part and re-runs removal flips on the remaining gate, so looser
   parts earn `proven_effective_conditional` with the removed parts
   named -- conditional evidence, never silently upgraded. Presence
   is never effect: a part whose removal flips no probe at any stage
   stays `effect_unknown`, however present it is. A part that does
   not build or step is `unavailable` -- an engine refusal blocks the
   transfer, but that is not evidence the part's policy decided anything,
   so it can never be upgraded to proven_effective. Effect is proven for
   the stated probes only; the probe set is served with the verdict so a
   reader can see exactly what was and was not shown.

2. Journal / anchor integrity. Hash-chained journal entries and the
   apply-time anchor tables are verified before any positive row is
   served from them: sequence gap, duplicate sequence, corrupt entry
   hash, broken prev-hash link, malformed entry, altered record digest,
   block-root mismatch, parent-hash mismatch, orphan record, or a lost
   watermark each refuse labelled (`incomplete` / `unavailable` /
   `anchor_mismatch`) with zero positive rows. Refusal over false rows.

Node-local evidence only: no consensus, wire, or engine changes. The
witness runs the registered clause bodies through the same policy
evaluator pools consensus uses; it does not mutate engine or chain
state, and removing a part is a counterfactual evaluation, never a
registry write.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

import active_rules
from consensus import sender_policy
from tau_policy import PolicyBuildError, PolicyStepError

MAX_PARTS = 4
MAX_PROBES = 64

PROVEN_EFFECTIVE = "proven_effective"
PROVEN_CONDITIONAL = "proven_effective_conditional"
EFFECT_UNKNOWN = "effect_unknown"
UNAVAILABLE = "unavailable"


def _gate(parts: Sequence[Tuple[int, str]], amount: int, pool: str,
          timeout=None) -> Tuple[Optional[bool], Optional[int], str]:
    """(blocked, blocking_part, detail) for one probe amount.

    blocked is None when the evaluator could not decide (build/step
    refusal): that outcome blocks in consensus, but as witness evidence
    it proves nothing about any part's policy, so it is kept distinct
    from a policy block instead of being folded into one.
    """
    evaluator = sender_policy.evaluator(pool)
    for part, body in parts:
        try:
            verdict = evaluator.verdict(
                body, sender_policy.clause_inputs({1: str(amount)}),
                timeout=timeout)
        except (PolicyBuildError, PolicyStepError) as exc:
            return None, part, str(exc)
        if verdict.blocked:
            return True, part, str(verdict.o5)
    return False, None, ""


def differential_witness(parts: Sequence[Tuple[int, str]],
                         probes: Sequence[int], *,
                         pool: str = "apply", timeout=None) -> Dict[str, Any]:
    """Per-part effect verdicts from removal flips over `probes`.

    `parts` is ascending (part, clause_body) pairs as registered;
    `probes` are transfer amounts (input stream i1). Returns the full
    gate verdict per probe, the gate-without-each-part verdicts, and a
    per-part label: proven_effective only with at least one
    blocked->allowed flip caused by removing that part alone.
    """
    parts = sorted(parts)
    probes = list(probes)
    if not parts or len(parts) > MAX_PARTS:
        return {"status": UNAVAILABLE,
                "detail": f"parts must be 1..{MAX_PARTS}, got {len(parts)}",
                "parts": []}
    if len({p for p, _ in parts}) != len(parts):
        return {"status": UNAVAILABLE, "detail": "duplicate part index",
                "parts": []}
    if any(not isinstance(b, str) or not b for _, b in parts):
        return {"status": UNAVAILABLE, "detail": "empty clause body",
                "parts": []}
    if not probes or len(probes) > MAX_PROBES:
        return {"status": UNAVAILABLE,
                "detail": f"probes must be 1..{MAX_PROBES}, got {len(probes)}",
                "parts": []}
    if any(not isinstance(a, int) or isinstance(a, bool) or a < 0
           for a in probes):
        return {"status": UNAVAILABLE,
                "detail": "probes must be non-negative integer amounts",
                "parts": []}

    full = [_gate(parts, amount, pool, timeout) for amount in probes]
    rows = []
    for part, _body in parts:
        without = [(p, b) for p, b in parts if p != part]
        reduced = [_gate(without, amount, pool, timeout)
                   for amount in probes]
        flips = [amount for amount, (fb, _, _), (rb, _, _)
                 in zip(probes, full, reduced)
                 if fb is True and rb is False]
        undecidable = [amount for amount, (fb, fp, _), (rb, rp, _)
                       in zip(probes, full, reduced)
                       if fb is None or rb is None]
        # The part itself failing to build/step anywhere it is reached
        # is unavailable, never proven: its block may be the refusal.
        own_refusal = any(fb is None and fp == part
                          for fb, fp, _ in full)
        if own_refusal:
            label = UNAVAILABLE
        elif flips:
            label = PROVEN_EFFECTIVE
        else:
            label = EFFECT_UNKNOWN
        rows.append({
            "part": part,
            "label": label,
            "flip_probes": flips,
            "undecidable_probes": undecidable,
            "without_part_blocked": [rb for rb, _, _ in reduced],
        })
    # Peeling witness: with nested caps only the tightest part flips
    # unconditionally; the looser parts are shadowed, not inactive.
    # Iteratively remove the part proven binding at the current stage
    # and re-run removal flips on the remaining gate. A part proven at
    # stage > 0 is labelled proven_effective_conditional with the
    # removed parts named -- conditional evidence, never silently
    # upgraded to the unconditional label. Parts that flip at no
    # stage (e.g. exact duplicates) stay effect_unknown.
    remaining = list(parts)
    removed: List[int] = []
    stage = 0
    by_part = {r["part"]: r for r in rows}
    while remaining:
        gate = [_gate(remaining, amount, pool, timeout)
                for amount in probes]
        progressed = False
        for part, _body in list(remaining):
            reduced_parts = [(p, b) for p, b in remaining if p != part]
            reduced = [_gate(reduced_parts, amount, pool, timeout)
                       for amount in probes]
            flips = [amount for amount, (fb, _, _), (rb, _, _)
                     in zip(probes, gate, reduced)
                     if fb is True and rb is False]
            row = by_part[part]
            if flips and row["label"] != UNAVAILABLE:
                if stage == 0:
                    row["label"] = PROVEN_EFFECTIVE
                    row["flip_probes"] = flips
                else:
                    row["label"] = PROVEN_CONDITIONAL
                    row["conditional_flip_probes"] = flips
                    row["conditioned_on_removed"] = list(removed)
                row["peeling_stage"] = stage
                remaining = reduced_parts
                removed.append(part)
                progressed = True
                stage += 1
                break
        if not progressed:
            break
    for row in rows:
        row.setdefault("peeling_stage", None)
        row.setdefault("conditional_flip_probes", [])
        row.setdefault("conditioned_on_removed", [])
    return {
        "status": "complete",
        "probes": probes,
        "full_gate_blocked": [fb for fb, _, _ in full],
        "full_gate_blocking_part": [fp for _, fp, _ in full],
        "parts": rows,
        "scope": ("effect proven for the stated probes only; "
                  "effect_unknown is not inactive"),
    }


# --- journal integrity -------------------------------------------------------

JOURNAL_GENESIS = "0" * 64


def journal_entry_hash(entry: Dict[str, Any]) -> str:
    """Hash of one journal entry over its canonical form, entry_hash
    itself excluded. Payload fields beyond seq/prev_hash are bound as
    given; key order is canonicalised, values are not interpreted."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def make_journal_entry(seq: int, prev_hash: str,
                       **payload: Any) -> Dict[str, Any]:
    entry = {"seq": seq, "prev_hash": prev_hash, **payload}
    entry["entry_hash"] = journal_entry_hash(entry)
    return entry


def verify_journal(entries: Sequence[Any]) -> Dict[str, Any]:
    """Verify a hash-chained journal before serving rows from it.

    Every corruption class refuses with zero positive rows: malformed
    entry is `unavailable`; gap, duplicate sequence, corrupt entry
    hash, and broken prev-hash link are `incomplete`. A journal that
    verifies returns its head hash and entry count only -- presence
    from a verified journal is still not effect.
    """
    def refuse(status: str, detail: str) -> Dict[str, Any]:
        return {"status": status, "detail": detail, "rows": [],
                "entries": 0, "head_hash": None}

    prev_hash = JOURNAL_GENESIS
    seen_seq = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return refuse(UNAVAILABLE, f"entry {index} is not an object")
        seq, prev, entry_hash = (entry.get("seq"), entry.get("prev_hash"),
                                 entry.get("entry_hash"))
        if (not isinstance(seq, int) or isinstance(seq, bool)
                or not isinstance(prev, str)
                or not isinstance(entry_hash, str)):
            return refuse(UNAVAILABLE, f"entry {index} is malformed")
        if seq in seen_seq:
            return refuse("incomplete", f"duplicate sequence {seq}")
        seen_seq.add(seq)
        if seq != index:
            return refuse("incomplete",
                          f"sequence gap: expected {index}, got {seq}")
        if prev != prev_hash:
            return refuse("incomplete",
                          f"broken prev-hash link at sequence {seq}")
        try:
            recomputed = journal_entry_hash(entry)
        except (TypeError, ValueError):
            return refuse(UNAVAILABLE, f"entry {index} is not canonicalisable")
        if recomputed != entry_hash:
            return refuse("incomplete",
                          f"corrupt entry hash at sequence {seq}")
        prev_hash = entry_hash
    return {"status": "complete", "detail": "", "rows": list(entries),
            "entries": len(entries), "head_hash": prev_hash}


def verify_anchor_tables() -> Dict[str, Any]:
    """Recompute the anchor index from its tables; refuse on tamper.

    Checks, in order: watermark present whenever anchor rows exist;
    every record digest recomputes; every block root recomputes from
    its records and binds the stored parent hash; stored parent hash
    matches the canonical block's previous_hash where that block is in
    the blocks table; no record names a block with no anchor block
    row. Any failure is `anchor_mismatch` with zero positive rows.
    Integrity only, as in active_rules: unkeyed digests detect partial
    corruption, not a DB-write adversary who recomputes the index.
    """
    def refuse(detail: str) -> Dict[str, Any]:
        return {"status": "anchor_mismatch", "detail": detail, "rows": []}

    conn = active_rules._conn(read_only=True)
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"rule_anchor_v2", "rule_anchor_blocks_v2",
                "rule_anchor_meta_v2"} <= tables:
            return {"status": "complete", "detail": "no anchor index",
                    "rows": [], "blocks": 0, "records": 0,
                    "anchor_root_all": active_rules.GENESIS_ROOT}
        watermark = conn.execute(
            "SELECT value FROM rule_anchor_meta_v2"
            " WHERE key='anchor_since_block'").fetchone()
        block_rows = conn.execute(
            "SELECT * FROM rule_anchor_blocks_v2"
            " ORDER BY block_number, block_hash").fetchall()
        records = conn.execute("SELECT * FROM rule_anchor_v2").fetchall()
        if block_rows and watermark is None:
            return refuse("anchor watermark missing while anchor rows exist")
        records_by_block: Dict[str, list] = {}
        for r in records:
            record = dict(r)
            if active_rules._record_digest(record) != record["record_digest"]:
                return refuse(
                    f"altered record digest for tx {record['tx_hash']}")
            records_by_block.setdefault(record["block_hash"], []).append(record)
        anchored = {r["block_hash"] for r in block_rows}
        orphans = sorted(set(records_by_block) - anchored)
        if orphans:
            return refuse(f"orphan anchor records for block {orphans[0]}")
        canonical_parent = {}
        if "blocks" in tables:
            canonical_parent = {
                r["block_hash"]: r["previous_hash"] for r in conn.execute(
                    "SELECT block_hash, previous_hash FROM blocks")}
        anchor_root = active_rules.GENESIS_ROOT
        for brow in block_rows:
            block_hash = brow["block_hash"]
            digests = sorted(r["record_digest"]
                             for r in records_by_block.get(block_hash, []))
            expected = active_rules._h(brow["parent_hash"], block_hash,
                                       *digests)
            if expected != brow["anchor_root"]:
                return refuse(f"anchor root mismatch at block {block_hash}")
            parent = canonical_parent.get(block_hash)
            if parent is not None and parent != brow["parent_hash"]:
                return refuse(f"parent hash mismatch at block {block_hash}")
            anchor_root = active_rules._h(anchor_root, block_hash,
                                          brow["anchor_root"])
        return {"status": "complete", "detail": "",
                "rows": [dict(r) for r in records],
                "blocks": len(block_rows), "records": len(records),
                "anchor_root_all": anchor_root}
    finally:
        conn.close()
