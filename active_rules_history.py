"""Bounty 02: header-checked historical active-rules registry.

Answers the active-rule units as of a canonical ancestor block --
named by hash or by height -- instead of only at the current head
(active_rules.get_active_rules). Node-local read surface only: no
consensus, wire, or engine changes; the read path writes 0 bytes.

What is verified before any unit is served:

- Canonicality: the target must lie on the header chain from the
  stored canonical head back to genesis. Every block on that path
  (genesis..head) has its header hash recomputed from the canonical
  header preimage and compared with its stored block hash, its
  header checked against the blocks-table columns, and its
  previous_hash checked against its parent. A stored fork block, an
  unknown hash, or a height past the head is a labelled refusal.
- Prefix bodies: for genesis..target, each block body is checked
  against its header -- tx_ids recomputed from the transactions, no
  duplicate transaction, merkle_root recomputed. Block 0 follows the
  real genesis shape: empty body with the all-zero merkle root is
  accepted (that is what genesis.json carries); a non-empty block 0
  must pass the same body check as any other block, no exemption.
- Prefix anchor: the apply-time anchor (active_rules) is verified
  for genesis..target only -- per-record digest recomputed, per-block
  anchor root recomputed from parent hash + block hash + sorted
  record digests, stored anchor parent_hash and block numbers checked
  against the verified headers, and every anchor record naming a
  transaction in the block cross-checked against that transaction
  (unit_id, account, sequence). Records naming no transaction in the
  block are the miner-rejected kind: digest/root-checked, but their
  attribution cannot be re-derived from the body and is not claimed
  to be. Anchor state after the target is not consulted and cannot
  refuse a historical answer. Watermark / legacy / incomplete
  labelling mirrors active_rules._derive: a prefix block at or after
  the anchor watermark with rule txs but no covering anchor serves
  labelled anchor_incomplete, never complete; a lost watermark with
  anchor rows present refuses.
- Units are then derived from the verified prefix bodies exactly as
  the head derivation derives them (presence, outcome summary,
  three-valued effect, nearest displacement candidate per shared
  output stream, coverage/anchor roots folded over the prefix).
  Later blocks cannot displace, cover, or otherwise colour the
  as-of answer.

Forged, mismatched, or non-canonical input is a labelled refusal
with zero units and zero anchor records -- never partial data.

Honest limits, stated in every answer:

- The target header's state_hash is included. It is committed by
  the header (it is in the header-hash preimage, so the recompute
  above binds it), but it is NOT recomputed from the rule units
  alone: it also commits to non-rule state (accounts, consensus
  rules, metadata), so this answer does not prove the served units
  reproduce state_hash.
- Header hash + linkage prove ancestry and body commitment, not
  block validity: Tau's o6/o7 verdict and the proposer's consensus
  proof are not rechecked here. Canonicality rests on the stored
  canonical head pointer plus the verified header chain under it.
- Bodies and anchors after the target are not checked; only their
  headers are, because ancestry is a header property.
- The anchor is an unkeyed, node-local integrity check (see
  active_rules): it detects partial corruption / altered records,
  not a DB-write adversary who recomputes the whole index. The
  body cross-check above still catches a recomputed anchor record
  that disagrees with the header-committed body.
- state_locator is not in the header preimage (block.BlockHeader
  .canonical_bytes), so it is neither verified nor served.

Cost is O(chain) per query, deadline-bounded, uncached: a historical
answer must reflect anchor writes and reorgs up to query time, and
the head derivation already pays the same pass per new head.
"""
from __future__ import annotations

import bisect
import json
import logging
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional

import active_rules
import block as block_module

logger = logging.getLogger(__name__)

__all__ = ["get_active_rules_as_of", "STATE_HASH_NOTE"]

STATE_HASH_NOTE = (
    "state_hash is committed by the target header (it is in the "
    "header-hash preimage) but is not recomputed from the rule "
    "units alone; it also commits to non-rule state, so this "
    "answer does not prove the served units reproduce state_hash."
)

_ZERO_HASH = "0" * 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX = re.compile(r"^[0-9a-f]*$")


class _Refuse(Exception):
    """Internal control flow: a labelled refusal, zero units."""

    def __init__(self, status: str, detail: str,
                 block_hash: Optional[str] = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.block_hash = block_hash


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.match(value) is not None


def _refusal(status: str, detail: str, *,
             requested_hash: Optional[str],
             requested_number: Optional[int],
             head: Optional[Dict[str, Any]],
             verified_target: Optional[Dict[str, Any]] = None,
             offending_block: Optional[str] = None) -> Dict[str, Any]:
    # state_hash is served only when the target header itself has
    # been recomputed and linked; an unverified header's claimed
    # state_hash is not echoed as if it meant something.
    as_of: Dict[str, Any] = {
        "block_hash": (verified_target or {}).get(
            "block_hash", requested_hash),
        "block_number": (verified_target or {}).get(
            "block_number", requested_number),
        "state_hash": (verified_target or {}).get("state_hash"),
        "state_hash_note": STATE_HASH_NOTE,
    }
    out: Dict[str, Any] = {
        "status": status,
        "detail": detail,
        "units": [],
        "anchor_records": [],
        "as_of": as_of,
        "head": head,
    }
    if offending_block:
        out["block_hash"] = offending_block
    return out


def _check_deadline(started: float, deadline_ms: float) -> None:
    if (time.monotonic() - started) * 1000 > deadline_ms:
        raise _Refuse("deadline_exceeded",
                      "historical derivation exceeded its deadline; "
                      "no partial units served")


def _column_path(conn: sqlite3.Connection, head_hash: str,
                 started: float, deadline_ms: float) -> List[Dict[str, Any]]:
    """Walk blocks-table linkage head -> genesis.

    Column-level only; header agreement is verified afterwards.
    Numbers must decrement by exactly one to block 0, which bounds
    the walk and rules out cycles.
    """
    path: List[Dict[str, Any]] = []
    seen = set()
    current: Optional[str] = head_hash
    expected_number: Optional[int] = None
    child_hash: Optional[str] = None
    while current is not None:
        _check_deadline(started, deadline_ms)
        if current in seen:
            raise _Refuse("parent_linkage_mismatch",
                          "cycle in canonical linkage", current)
        seen.add(current)
        row = conn.execute(
            "SELECT block_hash, block_number, previous_hash, timestamp,"
            " block_data FROM blocks WHERE block_hash=?",
            (current,)).fetchone()
        if row is None:
            if child_hash is None:
                raise _Refuse(
                    "authoritative_mismatch",
                    "canonical head hash has no stored block", current)
            raise _Refuse(
                "parent_linkage_mismatch",
                "parent block %s referenced by %s is not stored"
                % (current, child_hash), current)
        entry = dict(row)
        if not _is_int(entry["block_number"]) or entry["block_number"] < 0:
            raise _Refuse("parent_linkage_mismatch",
                          "stored block_number is not a non-negative int",
                          current)
        if expected_number is not None \
                and entry["block_number"] != expected_number:
            raise _Refuse(
                "parent_linkage_mismatch",
                "block_number %s does not follow child block_number %s"
                % (entry["block_number"], expected_number + 1), current)
        if not isinstance(entry["previous_hash"], str):
            raise _Refuse("parent_linkage_mismatch",
                          "stored previous_hash is not a string", current)
        path.append(entry)
        if entry["block_number"] == 0:
            if entry["previous_hash"] != _ZERO_HASH:
                raise _Refuse(
                    "parent_linkage_mismatch",
                    "block 0 previous_hash is not the zero hash", current)
            current = None
        else:
            expected_number = entry["block_number"] - 1
            child_hash = current
            current = entry["previous_hash"]
    path.reverse()
    return path


def _verify_header(entry: Dict[str, Any],
                   parent_hash: Optional[str]) -> None:
    """Parse one stored block and recompute its header hash.

    Strict field presence/types: a header-checked answer must not
    fabricate defaults (block.Block.from_dict fills missing fields;
    here a missing state_hash/merkle_root/previous_hash refuses).
    """
    block_hash = entry["block_hash"]
    try:
        data = json.loads(entry["block_data"])
    except Exception:
        raise _Refuse("header_mismatch",
                      "stored block_data is not valid JSON", block_hash)
    if not isinstance(data, dict) or not isinstance(data.get("header"), dict):
        raise _Refuse("header_mismatch",
                      "stored block_data has no header object", block_hash)
    # Historical genesis artifacts used `hash`; the runtime writes
    # `block_hash`. Either may name the block, both must agree with
    # the row when present, and one must be present.
    named = [data[k] for k in ("block_hash", "hash") if k in data]
    if not named or any(v != block_hash for v in named):
        raise _Refuse("header_mismatch",
                      "block_data hash does not match the stored "
                      "block hash", block_hash)
    header = data["header"]
    number = header.get("block_number")
    timestamp = header.get("timestamp")
    previous_hash = header.get("previous_hash")
    merkle_root = header.get("merkle_root")
    proposer = header.get("proposer_pubkey")
    state_hash = header.get("state_hash")
    if not _is_int(number) or number < 0 \
            or not _is_int(timestamp) or timestamp < 0 \
            or not _is_hex64(previous_hash) \
            or not _is_hex64(merkle_root) \
            or not _is_hex64(state_hash) \
            or not isinstance(proposer, str) \
            or len(proposer) % 2 != 0 or _HEX.match(proposer) is None:
        raise _Refuse("header_mismatch",
                      "header fields missing or malformed", block_hash)
    if number != entry["block_number"] \
            or previous_hash != entry["previous_hash"] \
            or timestamp != entry["timestamp"]:
        raise _Refuse("header_mismatch",
                      "header does not match the blocks-table columns",
                      block_hash)
    expected_parent = _ZERO_HASH if parent_hash is None else parent_hash
    if previous_hash != expected_parent:
        raise _Refuse("parent_linkage_mismatch",
                      "header previous_hash does not name its parent",
                      block_hash)
    recomputed = block_module.sha256_hex(
        block_module.BlockHeader(
            block_number=number,
            previous_hash=previous_hash,
            timestamp=timestamp,
            merkle_root=merkle_root,
            proposer_pubkey=proposer,
            state_hash=state_hash,
        ).canonical_bytes())
    if recomputed != block_hash:
        raise _Refuse("header_mismatch",
                      "recomputed header hash does not match the "
                      "stored block hash", block_hash)
    # Body shape is validated in _verify_body, prefix only: a suffix
    # block's body must not refuse a historical answer.
    transactions = data.get("transactions")
    tx_ids = data.get("tx_ids")
    entry["header"] = {
        "block_number": number,
        "previous_hash": previous_hash,
        "timestamp": timestamp,
        "merkle_root": merkle_root,
        "proposer_pubkey": proposer,
        "state_hash": state_hash,
    }
    entry["transactions"] = transactions
    entry["tx_ids"] = tx_ids


def _verify_body(entry: Dict[str, Any]) -> None:
    """Merkle/body check for one prefix block (header already verified)."""
    block_hash = entry["block_hash"]
    header = entry["header"]
    transactions = entry["transactions"]
    if not isinstance(transactions, list) \
            or not all(isinstance(tx, dict) for tx in transactions) \
            or not isinstance(entry["tx_ids"], list) \
            or not all(_is_hex64(tx_id) for tx_id in entry["tx_ids"]):
        raise _Refuse("body_mismatch",
                      "transactions/tx_ids missing or malformed",
                      block_hash)
    try:
        ids = [block_module.compute_tx_hash(tx) for tx in transactions]
    except Exception as exc:
        raise _Refuse("body_mismatch",
                      "transactions cannot be hashed (%s)" % exc, block_hash)
    if header["block_number"] == 0 and not transactions:
        # Real genesis: empty body, all-zero merkle root (the empty
        # tree root is also accepted). tx_ids must still be empty.
        if entry["tx_ids"] != [] or header["merkle_root"] not in (
                _ZERO_HASH, block_module.compute_merkle_root([])):
            raise _Refuse("body_mismatch",
                          "empty block 0 body does not match its "
                          "merkle_root/tx_ids", block_hash)
        entry["computed_tx_ids"] = ids
        return
    # An odd merkle level repeats its last node, so [a, b, c] and
    # [a, b, c, c] share a root: duplicates refuse, as in
    # block.Block.verify_body.
    if len(set(ids)) != len(ids):
        raise _Refuse("body_mismatch",
                      "duplicate transaction in block body", block_hash)
    if entry["tx_ids"] != ids:
        raise _Refuse("body_mismatch",
                      "tx_ids do not match the transactions", block_hash)
    if block_module.compute_merkle_root(ids) != header["merkle_root"]:
        raise _Refuse("body_mismatch",
                      "merkle_root does not match the transactions",
                      block_hash)
    entry["computed_tx_ids"] = ids


def _verify_prefix_anchor(conn: sqlite3.Connection,
                          prefix: List[Dict[str, Any]],
                          started: float, deadline_ms: float):
    """Verify anchor digest/root/parent for the prefix.

    Returns (anchor_records, anchor_root, missing_anchor_blocks,
    pre_anchor_blocks, anchor_since_block, counts). Mirrors the
    watermark/legacy/incomplete labelling of active_rules._derive,
    scoped to the prefix; anchor rows after the target are ignored.
    """
    prefix_hashes = [e["block_hash"] for e in prefix]
    prefix_set = set(prefix_hashes)
    by_hash = {e["block_hash"]: e for e in prefix}
    # Rule txs per prefix block, and every tx by hash for the
    # anchor cross-check.
    rule_txs_by_block: Dict[str, List[str]] = {}
    tx_by_block_hash: Dict[Any, Dict[str, Any]] = {}
    for entry in prefix:
        rule_txs = []
        for tx, tx_hash in zip(entry["transactions"],
                               entry["computed_tx_ids"]):
            tx_by_block_hash[(entry["block_hash"], tx_hash)] = tx
            if active_rules.rule_text_of(tx) is not None:
                rule_txs.append(tx_hash)
        if rule_txs:
            rule_txs_by_block[entry["block_hash"]] = rule_txs

    def _has_table(name: str) -> bool:
        return conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (name,)).fetchone() is not None

    anchor_since_block: Optional[int] = None
    if _has_table("rule_anchor_meta_v2"):
        row = conn.execute(
            "SELECT value FROM rule_anchor_meta_v2"
            " WHERE key='anchor_since_block'").fetchone()
        if row is not None:
            try:
                anchor_since_block = int(row["value"])
            except (TypeError, ValueError):
                raise _Refuse("anchor_mismatch",
                              "anchor watermark is not an integer")
    have_anchor = _has_table("rule_anchor_v2") and \
        _has_table("rule_anchor_blocks_v2")
    anchor_rows_exist = False
    if have_anchor:
        anchor_rows_exist = conn.execute(
            "SELECT 1 FROM rule_anchor_blocks_v2 LIMIT 1"
        ).fetchone() is not None
    if anchor_since_block is None and anchor_rows_exist:
        # Watermark lost while anchors exist: refuse labelled rather
        # than infer the boundary (mirrors active_rules._derive).
        raise _Refuse("anchor_mismatch",
                      "anchor watermark missing while anchor rows exist")
    if anchor_since_block is None \
            and active_rules._attempted_since is not None:
        anchor_since_block = active_rules._attempted_since

    anchor_root = active_rules.GENESIS_ROOT
    anchor_records: List[Dict[str, Any]] = []
    anchored: Dict[str, set] = {}
    counts = {"anchor_blocks_verified": 0,
              "anchor_records_verified": 0,
              "anchor_records_not_in_block": 0}
    if have_anchor:
        anchor_block_rows = {
            r["block_hash"]: r for r in conn.execute(
                "SELECT * FROM rule_anchor_blocks_v2").fetchall()
            if r["block_hash"] in prefix_set}
        records_by_block: Dict[str, List[Any]] = {}
        for r in conn.execute("SELECT * FROM rule_anchor_v2").fetchall():
            if r["block_hash"] in prefix_set:
                records_by_block.setdefault(r["block_hash"], []).append(r)
        for block_hash in prefix_hashes:
            _check_deadline(started, deadline_ms)
            brow = anchor_block_rows.get(block_hash)
            if brow is None:
                continue
            entry = by_hash[block_hash]
            if brow["parent_hash"] != entry["header"]["previous_hash"]:
                raise _Refuse(
                    "anchor_mismatch",
                    "anchor parent_hash does not match the verified "
                    "header previous_hash", block_hash)
            if brow["block_number"] != entry["header"]["block_number"]:
                raise _Refuse(
                    "anchor_mismatch",
                    "anchor block_number does not match the verified "
                    "header", block_hash)
            digests = []
            for row in records_by_block.get(block_hash, []):
                rec = dict(row)
                if rec["block_number"] != entry["header"]["block_number"]:
                    raise _Refuse(
                        "anchor_mismatch",
                        "anchor record block_number does not match the "
                        "verified header", block_hash)
                if active_rules._record_digest(rec) != rec["record_digest"]:
                    raise _Refuse("anchor_mismatch",
                                  "anchor record digest mismatch",
                                  block_hash)
                tx = tx_by_block_hash.get((block_hash, rec["tx_hash"]))
                if tx is None:
                    # Miner-rejected kind: anchored against the block
                    # that excluded it; not re-derivable from the body.
                    counts["anchor_records_not_in_block"] += 1
                else:
                    text = active_rules.rule_text_of(tx)
                    if text is None \
                            or rec["unit_id"] != active_rules.unit_id(text) \
                            or rec["account"] != str(
                                tx.get("sender_pubkey") or "") \
                            or rec["sequence"] != tx.get("sequence_number"):
                        raise _Refuse(
                            "anchor_mismatch",
                            "anchor record disagrees with the "
                            "header-committed transaction", block_hash)
                digests.append(rec["record_digest"])
                anchor_records.append(rec)
                counts["anchor_records_verified"] += 1
            expected_root = active_rules._h(
                brow["parent_hash"], block_hash, *sorted(digests))
            if expected_root != brow["anchor_root"]:
                raise _Refuse("anchor_mismatch",
                              "anchor root mismatch", block_hash)
            anchored[block_hash] = {
                r["tx_hash"] for r in records_by_block.get(block_hash, [])}
            anchor_root = active_rules._h(
                anchor_root, block_hash, brow["anchor_root"])
            counts["anchor_blocks_verified"] += 1

    missing_anchor_blocks: List[str] = []
    pre_anchor_blocks = 0
    for block_hash, tx_hashes in rule_txs_by_block.items():
        if set(tx_hashes).issubset(anchored.get(block_hash, set())):
            continue
        number = by_hash[block_hash]["header"]["block_number"]
        if anchor_since_block is None or number < anchor_since_block:
            pre_anchor_blocks += 1
        else:
            missing_anchor_blocks.append(block_hash)
    return (anchor_records, anchor_root, missing_anchor_blocks,
            pre_anchor_blocks, anchor_since_block, counts)


def _derive_units(prefix: List[Dict[str, Any]],
                  anchor_records: List[Dict[str, Any]],
                  started: float, deadline_ms: float):
    """Unit derivation over the verified prefix, mirroring _derive.

    Anchor lookup is keyed by (block_hash, tx_hash): the same tx in
    two prefix blocks keeps each block's own anchored outcome.
    """
    coverage_root = active_rules.GENESIS_ROOT
    units: Dict[str, Dict[str, Any]] = {}
    submissions: List[Dict[str, Any]] = []
    for entry in prefix:
        _check_deadline(started, deadline_ms)
        block_hash = entry["block_hash"]
        number = entry["header"]["block_number"]
        block_units = []
        for tx, tx_hash in zip(entry["transactions"],
                               entry["computed_tx_ids"]):
            text = active_rules.rule_text_of(tx)
            if text is None:
                continue
            uid = active_rules.unit_id(text)
            block_units.append(uid)
            submissions.append({
                "tx_hash": tx_hash,
                "account": str(tx.get("sender_pubkey") or ""),
                "sequence": tx.get("sequence_number"),
                "unit_id": uid,
                "block_hash": block_hash,
                "block_number": number,
            })
            unit = units.setdefault(uid, {
                "unit_id": uid,
                "rule_text": text.strip(),
                "first_block": block_hash,
                "first_block_number": number,
                "last_block": block_hash,
                "last_block_number": number,
                "accounts": set(),
                "occurrences": 0,
                "outputs": active_rules.output_streams(text),
                "last_pos": -1,
            })
            unit["accounts"].add(str(tx.get("sender_pubkey") or ""))
            unit["occurrences"] += 1
            unit["last_block"] = block_hash
            unit["last_block_number"] = number
            unit["last_pos"] = len(submissions) - 1
        coverage_root = active_rules._h(
            coverage_root, block_hash, *sorted(block_units))

    by_block_tx = {(r["block_hash"], r["tx_hash"]): r
                   for r in anchor_records}
    groups: Dict[Any, int] = {}
    for sub in submissions:
        key = (sub["account"], sub["sequence"], sub["unit_id"])
        groups[key] = groups.get(key, 0) + 1

    outcomes_by_unit: Dict[str, Dict[str, int]] = {}
    for sub in submissions:
        summary = outcomes_by_unit.setdefault(
            sub["unit_id"], {"accepted": 0, "rejected": 0, "unknown": 0})
        rec = by_block_tx.get((sub["block_hash"], sub["tx_hash"]))
        if rec is None:
            summary["unknown"] += 1
        elif rec["outcome"] == "accepted":
            summary["accepted"] += 1
        else:
            summary["rejected"] += 1

    # Displacement candidates: nearest later eligible unit per shared
    # output stream, candidate-only and explicitly not exhaustive --
    # same labelling as the head derivation. Later means later within
    # the prefix; blocks after the target do not exist for this answer.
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
        unit = units[uid]
        summary = outcomes_by_unit.get(
            uid, {"accepted": 0, "rejected": 0, "unknown": 0})
        by_candidate: Dict[str, List[str]] = {}
        for stream in unit["outputs"]:
            entries = eligible_by_stream.get(stream, [])
            idx = bisect.bisect_right(entries, (unit["last_pos"], uid))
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
        accepted_no_candidate = summary["accepted"] > 0 and not candidates
        unit_list.append({
            "unit_id": uid,
            "rule_text": unit["rule_text"],
            "accounts": sorted(unit["accounts"]),
            "occurrences": unit["occurrences"],
            "first_block": unit["first_block"],
            "first_block_number": unit["first_block_number"],
            "last_block": unit["last_block"],
            "last_block_number": unit["last_block_number"],
            "outputs": unit["outputs"],
            "effect": ("present_accepted" if accepted_no_candidate
                       else "present_effect_unknown"),
            "outcome_summary": summary,
            "displacement_candidates": candidates,
            "candidates_exhaustive": False,
        })

    covered = sum(
        1 for sub in submissions
        if (sub["block_hash"], sub["tx_hash"]) in by_block_tx)
    if not submissions or covered == len(submissions):
        attribution = "full"
    elif covered == 0:
        attribution = "none"
    else:
        attribution = "partial"
    duplicate_groups = sum(1 for v in groups.values() if v > 1)
    return unit_list, coverage_root, attribution, duplicate_groups


def get_active_rules_as_of(block_hash: Optional[str] = None,
                           block_number: Optional[int] = None,
                           *,
                           account: Optional[str] = None,
                           deadline_ms: float = active_rules.DEFAULT_DEADLINE_MS
                           ) -> Dict[str, Any]:
    """Active-rule units as of a canonical ancestor block.

    Name the target by ``block_hash`` or by ``block_number`` (height);
    if both are given they must agree. Served statuses are
    ``complete`` and ``anchor_incomplete`` (mirroring
    active_rules.get_active_rules); every forged / mismatched /
    non-canonical case is a labelled refusal with zero units.
    """
    started = time.monotonic()
    requested_hash = block_hash if isinstance(block_hash, str) else None
    requested_number = block_number if _is_int(block_number) else None
    head_info: Optional[Dict[str, Any]] = None
    verified_target: Optional[Dict[str, Any]] = None

    def refuse(status: str, detail: str,
               offending: Optional[str] = None) -> Dict[str, Any]:
        return _refusal(status, detail,
                        requested_hash=requested_hash,
                        requested_number=requested_number,
                        head=head_info,
                        verified_target=verified_target,
                        offending_block=offending)

    if block_hash is None and block_number is None:
        return refuse("invalid_target",
                      "name the target by block_hash or block_number")
    if block_hash is not None and not _is_hex64(block_hash):
        return refuse("invalid_target",
                      "block_hash is not a 64-char lowercase hex hash")
    if block_number is not None and (not _is_int(block_number)
                                     or block_number < 0):
        return refuse("invalid_target",
                      "block_number is not a non-negative integer")
    if isinstance(deadline_ms, bool) \
            or not isinstance(deadline_ms, (int, float)):
        return refuse("invalid_target", "deadline_ms is not a number")
    if deadline_ms <= 0:
        return refuse("deadline_exceeded",
                      "deadline already exceeded; no units served")

    try:
        conn = active_rules._conn(read_only=True)
        try:
            row = conn.execute(
                "SELECT value FROM chain_state"
                " WHERE key='canonical_head_hash'").fetchone()
            head_hash = row[0] if row else None
            if not _is_hex64(head_hash):
                raise _Refuse("authoritative_mismatch",
                              "no canonical head hash is stored")
            path = _column_path(conn, head_hash, started, deadline_ms)
            head_entry = path[-1]
            head_info = {"block_hash": head_hash,
                         "block_number": head_entry["block_number"]}
            row = conn.execute(
                "SELECT value FROM chain_state"
                " WHERE key='canonical_head_number'").fetchone()
            if row is not None:
                try:
                    stored_head_number = int(row[0])
                except (TypeError, ValueError):
                    stored_head_number = None
                if stored_head_number != head_entry["block_number"]:
                    raise _Refuse(
                        "authoritative_mismatch",
                        "stored canonical_head_number does not match "
                        "the canonical head block", head_hash)

            # Resolve the target on the canonical path.
            target_index: Optional[int] = None
            if block_hash is not None:
                for idx, entry in enumerate(path):
                    if entry["block_hash"] == block_hash:
                        target_index = idx
                        break
                if target_index is None:
                    exists = conn.execute(
                        "SELECT 1 FROM blocks WHERE block_hash=?",
                        (block_hash,)).fetchone() is not None
                    if exists:
                        raise _Refuse(
                            "target_not_canonical",
                            "block is stored but is not an ancestor of "
                            "the canonical head", block_hash)
                    raise _Refuse("target_not_found",
                                  "no stored block has that hash",
                                  block_hash)
                if block_number is not None \
                        and path[target_index]["block_number"] != block_number:
                    raise _Refuse(
                        "target_mismatch",
                        "block_hash is canonical at height %s, not %s"
                        % (path[target_index]["block_number"], block_number),
                        block_hash)
            else:
                if block_number > head_entry["block_number"]:
                    raise _Refuse(
                        "target_not_canonical",
                        "height %s is past the canonical head height %s"
                        % (block_number, head_entry["block_number"]))
                # Column walk enforces numbers decrementing to 0, so
                # index == height on the canonical path.
                target_index = block_number
                if path[target_index]["block_number"] != block_number:
                    raise _Refuse("parent_linkage_mismatch",
                                  "canonical path heights are not "
                                  "contiguous from genesis")
            prefix = path[:target_index + 1]
            suffix = path[target_index + 1:]

            # Headers + linkage: prefix first (so a verified target
            # header is known before any suffix refusal), then the
            # suffix headers that prove ancestry. Bodies/anchors are
            # prefix-only.
            parent_hash: Optional[str] = None
            for entry in prefix:
                _check_deadline(started, deadline_ms)
                _verify_header(entry, parent_hash)
                parent_hash = entry["block_hash"]
            target = prefix[-1]
            verified_target = {
                "block_hash": target["block_hash"],
                "block_number": target["header"]["block_number"],
                "state_hash": target["header"]["state_hash"],
            }
            for entry in suffix:
                _check_deadline(started, deadline_ms)
                _verify_header(entry, parent_hash)
                parent_hash = entry["block_hash"]

            for entry in prefix:
                _check_deadline(started, deadline_ms)
                _verify_body(entry)

            (anchor_records, anchor_root, missing_anchor_blocks,
             pre_anchor_blocks, anchor_since_block, anchor_counts) = \
                _verify_prefix_anchor(conn, prefix, started, deadline_ms)
        finally:
            conn.close()
    except _Refuse as exc:
        return refuse(exc.status, exc.detail, exc.block_hash)
    except sqlite3.Error as exc:
        return refuse("authoritative_mismatch",
                      "canonical chain cannot be read: %s" % exc)

    try:
        unit_list, coverage_root, attribution, duplicate_groups = \
            _derive_units(prefix, anchor_records, started, deadline_ms)
    except _Refuse as exc:
        return refuse(exc.status, exc.detail, exc.block_hash)

    served_records = [
        {k: r[k] for k in ("tx_hash", "account", "sequence", "unit_id",
                           "outcome", "reason", "block_hash",
                           "block_number")}
        for r in anchor_records
    ]
    if account:
        unit_list = [u for u in unit_list if account in u["accounts"]]
        served_records = [r for r in served_records
                          if r["account"] == account]

    header = target["header"]
    return {
        "status": ("anchor_incomplete" if missing_anchor_blocks
                   else "complete"),
        "attribution": attribution,
        "missing_anchor_blocks": missing_anchor_blocks,
        "anchor_coverage": {
            "anchor_since_block": anchor_since_block,
            "pre_anchor_blocks": pre_anchor_blocks,
        },
        "as_of": {
            "block_hash": target["block_hash"],
            "block_number": header["block_number"],
            "previous_hash": header["previous_hash"],
            "timestamp": header["timestamp"],
            "merkle_root": header["merkle_root"],
            "proposer_pubkey": header["proposer_pubkey"],
            "state_hash": header["state_hash"],
            "state_hash_note": STATE_HASH_NOTE,
        },
        "head": head_info,
        "coverage_root": coverage_root,
        "anchor_root": anchor_root,
        "units": unit_list,
        "anchor_records": served_records,
        "duplicate_groups": duplicate_groups,
        "verification": {
            "header_hash_recomputed_blocks": len(path),
            "parent_linkage_verified": True,
            "body_verified_blocks": len(prefix),
            "suffix_header_only_blocks": len(suffix),
            **anchor_counts,
            "notes": [
                STATE_HASH_NOTE,
                "Header hash and linkage prove ancestry and body "
                "commitment, not block validity: Tau o6/o7 and the "
                "consensus proof are not rechecked here.",
                "Bodies and anchors after the target block are not "
                "checked and do not affect this answer; suffix "
                "headers are checked only to prove ancestry.",
                "The anchor is an unkeyed node-local integrity "
                "check, not a commitment against a DB-write "
                "adversary who recomputes the whole index.",
                "state_locator is not in the header preimage, so it "
                "is neither verified nor served.",
            ],
        },
    }
