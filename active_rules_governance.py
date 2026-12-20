"""Governance activation attribution over the canonical chain.

Read-only scan of canonical ``consensus_rule_update`` and
``consensus_rule_vote`` transactions: who first sent each exact
revision text, which later updates carry the same text, when each
update was proposed and at what height it was set to activate, and
which canonical votes name it.

Honesty bounds, stated in the output itself:

- Canonical prefix only. The loader reads
  ``db.get_canonical_blocks_at_or_after_height(0)`` (the canonical
  path resolved from the head, per AGENTS.md), never the whole
  ``blocks`` table, so orphan-fork updates are excluded. The pure
  scan additionally verifies height sequence and ``previous_hash``
  linkage and stops at the first break: only the verified prefix is
  attributed, the excluded suffix is counted and named.
- ``update_id`` IS derivable from an update transaction:
  ``consensus.serialization.compute_update_id(rule_revisions,
  activate_at_height, host_contract_patch)`` -- BLAKE3 over the
  canonical serialization, sender/sequence/fee/signature excluded.
  Votes therefore link to updates exactly, by the root ``update_id``
  hex a vote carries. The same payload from a second sender is the
  same ``update_id`` (a duplicate submission; first-sender credit
  stays with the first canonical sender). The same text at a
  different activation height or with a different patch is a
  different ``update_id``.
- Status is height arithmetic only: ``pending_activation`` while
  head < activate_at_height, ``activation_height_reached`` once
  head >= activate_at_height. Reaching the height does NOT prove
  the engine activated anything: an update that never met the
  approval threshold expires to archival at that same height
  (``ConsensusLifecycleManager.process_height_transitions``), and
  height alone cannot distinguish expired-unapproved from
  scheduled-and-activated. No status here says "activated".
- Votes counted here are canonical vote transactions, deduplicated
  per voter -- not a replay of the lifecycle tally. Validator
  eligibility at vote time, the approval threshold, promotion and
  expiry are not replayed, so a counted voter may not have counted
  toward promotion, and a vote cast after promotion/expiry still
  appears. Exclusions from the counted set (duplicate voter,
  ``approve=False``, vote before the update's first canonical
  proposal, vote naming no canonical update) are each reported,
  never silently dropped.
- Votes attach to a whole update, not to one revision text: a
  multi-revision update's votes appear under each of its texts,
  labelled ``vote_scope: "whole_update"``; summing vote counts
  across texts double-counts such votes.
- Same text means exact string equality as stored (the form
  ``update_id`` is computed over). Whitespace variants are
  different texts here.

Node-local read surface only: no consensus, wire, or engine
changes, and nothing is submitted or mutated.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

PENDING = "pending_activation"
REACHED = "activation_height_reached"

ACTIVATION_HONESTY = (
    "activation_height_reached means only that the canonical head "
    "height is >= activate_at_height. It does not prove the "
    "approval threshold was met, that the update was scheduled, or "
    "that the engine activated it: a pending update that never met "
    "the threshold expires to archival at that same height "
    "(consensus.governance process_height_transitions), which "
    "height alone cannot distinguish from activation.")

UPDATE_ID_DERIVATION = {
    "derivable": True,
    "method": (
        "consensus.serialization.compute_update_id(rule_revisions, "
        "activate_at_height, host_contract_patch): BLAKE3 over the "
        "canonical serialization of those three root fields; "
        "sender_pubkey, sequence_number, expiration, fee and "
        "signature are excluded"),
    "votes_linkable": True,
    "consequences": (
        "identical payload from a second sender derives the same "
        "update_id (duplicate submission, first sender keeps "
        "credit); same text at a different activate_at_height or "
        "with a different host_contract_patch derives a different "
        "update_id and needs its own votes"),
}

VOTE_COUNTING = {
    "counted": (
        "distinct sender_pubkey values with at least one canonical "
        "consensus_rule_vote naming this update_id, approve=True, "
        "at or after the update's first canonical proposal "
        "(block height, then transaction index)"),
    "not_a_lifecycle_tally": (
        "validator eligibility at vote time, approval threshold, "
        "promotion and expiry are not replayed; a counted voter "
        "may not have counted toward promotion, and votes after "
        "promotion/expiry still appear as canonical vote txs"),
    "exclusions_reported": (
        "duplicate votes by one voter, approve=False votes, votes "
        "before the first canonical proposal, and votes naming no "
        "canonical update (unlinked_votes) are counted separately, "
        "never folded into the counted set"),
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tx_hash(tx: Dict[str, Any]) -> Optional[str]:
    """Same formula as block.compute_tx_hash, without importing
    block/config into this read surface. None if unserializable."""
    try:
        raw = json.dumps(tx, sort_keys=True,
                         separators=(",", ":")).encode()
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(raw).hexdigest()


def _height_of(block: Dict[str, Any]) -> Optional[int]:
    header = block.get("header") if isinstance(
        block.get("header"), dict) else {}
    height = header.get("block_number", block.get("block_number"))
    if isinstance(height, bool) or not isinstance(height, int):
        return None
    return height


def _previous_hash_of(block: Dict[str, Any]) -> Optional[str]:
    header = block.get("header") if isinstance(
        block.get("header"), dict) else {}
    prev = header.get("previous_hash", block.get("previous_hash"))
    return prev if isinstance(prev, str) else None


def _status(head_height: Optional[int], activate_at: int) -> str:
    if head_height is not None and head_height >= activate_at:
        return REACHED
    return PENDING


def _canonical_prefix(
        blocks: Sequence[Dict[str, Any]],
        head_height: Optional[int],
) -> Tuple[List[Tuple[int, Dict[str, Any]]], Dict[str, Any]]:
    """The verified canonical prefix: sequential heights, each
    block's previous_hash naming the block before it, optionally
    capped at ``head_height`` (an as-of historical head). Anything
    past the cap or past the first linkage break -- including an
    orphan-fork block spliced into the sequence -- is excluded and
    counted, never attributed."""
    prefix: List[Tuple[int, Dict[str, Any]]] = []
    info: Dict[str, Any] = {
        "truncated": False,
        "truncation_reason": None,
        "excluded_suffix_blocks": 0,
        "excluded_beyond_head_blocks": 0,
    }
    for i, block in enumerate(blocks):
        if not isinstance(block, dict):
            info.update(truncated=True,
                        truncation_reason=f"block at index {i} is "
                                          "not a dict",
                        excluded_suffix_blocks=len(blocks) - i)
            break
        height = _height_of(block)
        if height is None:
            info.update(truncated=True,
                        truncation_reason=f"block at index {i} has "
                                          "no integer block_number",
                        excluded_suffix_blocks=len(blocks) - i)
            break
        if head_height is not None and height > head_height:
            info["excluded_beyond_head_blocks"] = len(blocks) - i
            break
        if prefix:
            prev_height, prev_block = prefix[-1]
            if height != prev_height + 1:
                info.update(
                    truncated=True,
                    truncation_reason=(
                        f"height {height} does not follow "
                        f"{prev_height} (fork or gap block)"),
                    excluded_suffix_blocks=len(blocks) - i)
                break
            prev_hash = prev_block.get("block_hash")
            if not isinstance(prev_hash, str) or not prev_hash \
                    or _previous_hash_of(block) != prev_hash:
                info.update(
                    truncated=True,
                    truncation_reason=(
                        f"block {height} previous_hash does not "
                        f"name block {prev_height}"),
                    excluded_suffix_blocks=len(blocks) - i)
                break
        prefix.append((height, block))
    return prefix, info


def _empty_vote_summary() -> Dict[str, Any]:
    return {
        "vote_scope": "whole_update",
        "vote_txs": 0,
        "approving_vote_txs": 0,
        "non_approving_vote_txs": 0,
        "votes_before_first_proposal_txs": 0,
        "counted_approving_voters": [],
        "counted_approving_voter_count": 0,
        "duplicate_approving_vote_txs": 0,
        "non_approving_voters": [],
        "voters": [],
    }


def governance_attribution(
        blocks: Sequence[Dict[str, Any]],
        *,
        head_height: Optional[int] = None,
) -> Dict[str, Any]:
    """Attribute governance updates/votes over an ordered canonical
    block sequence. Pure: ``blocks`` are block dicts as stored
    (header/block_hash/transactions). ``head_height`` caps the
    scan at a historical head; status is as of the last scanned
    block either way."""
    from consensus.governance import (parse_consensus_rule_update,
                                      parse_consensus_rule_vote)

    prefix, prefix_info = _canonical_prefix(blocks, head_height)
    head = None
    if prefix:
        last_height, last_block = prefix[-1]
        head = {"height": last_height,
                "hash": last_block.get("block_hash")}
    as_of = head["height"] if head else None

    updates: List[Dict[str, Any]] = []          # per update tx
    by_update_id: Dict[str, Dict[str, Any]] = {}  # first submission
    revision_rows: Dict[str, Dict[str, Any]] = {}
    revision_order: List[str] = []
    malformed: List[Dict[str, Any]] = []
    raw_votes: List[Dict[str, Any]] = []

    for height, block in prefix:
        block_hash = block.get("block_hash")
        txs = block.get("transactions")
        if not isinstance(txs, list):
            continue
        for tx_index, tx in enumerate(txs):
            if not isinstance(tx, dict):
                continue
            tx_type = tx.get("tx_type")
            if tx_type == "consensus_rule_update":
                parsed = parse_consensus_rule_update(tx)
                if parsed is None:
                    malformed.append({
                        "kind": "consensus_rule_update",
                        "height": height, "block_hash": block_hash,
                        "tx_index": tx_index,
                        "tx_hash": _tx_hash(tx),
                        "reason": "parse_consensus_rule_update "
                                  "rejected the root fields "
                                  "(rule_revisions not a list, "
                                  "activate_at_height not an int, "
                                  "or host_contract_patch not a "
                                  "dict/null)"})
                    continue
                update_id: Optional[str] = None
                underivable_reason = None
                try:
                    update_id = parsed.update_id_hex
                except Exception as exc:  # non-str revision, bad
                    # patch value, out-of-range height, ...
                    underivable_reason = (
                        f"compute_update_id failed: {exc}; votes "
                        "cannot be linked to this update")
                sender = parsed.proposer_pubkey
                first_submission = update_id is not None and \
                    update_id not in by_update_id
                row: Dict[str, Any] = {
                    "update_id": update_id,
                    "update_id_derivable": update_id is not None,
                    "sender": sender,
                    "proposed_height": height,
                    "block_hash": block_hash,
                    "tx_index": tx_index,
                    "tx_hash": _tx_hash(tx),
                    "rule_revisions": list(parsed.rule_revisions),
                    "activate_at_height":
                        int(parsed.activate_at_height),
                    "host_contract_patch":
                        parsed.host_contract_patch,
                    "status": _status(as_of,
                                      int(parsed.activate_at_height)),
                    "activate_height_already_reached_at_proposal":
                        height >= int(parsed.activate_at_height),
                    "first_submission_of_update_id": first_submission,
                    "duplicate_of": None,
                    "votes": _empty_vote_summary(),
                }
                if underivable_reason:
                    row["update_id_underivable_reason"] = \
                        underivable_reason
                if update_id is not None and not first_submission:
                    first = by_update_id[update_id]
                    row["duplicate_of"] = {
                        "sender": first["sender"],
                        "proposed_height": first["proposed_height"],
                        "block_hash": first["block_hash"],
                        "tx_index": first["tx_index"],
                    }
                updates.append(row)
                if first_submission:
                    by_update_id[update_id] = row

                for revision_index, text in enumerate(
                        parsed.rule_revisions):
                    if not isinstance(text, str):
                        malformed.append({
                            "kind": "rule_revision",
                            "height": height,
                            "block_hash": block_hash,
                            "tx_index": tx_index,
                            "revision_index": revision_index,
                            "reason": "revision is not a string; "
                                      "not attributed as text"})
                        continue
                    rid = _sha(text)
                    entry = revision_rows.get(rid)
                    if entry is None:
                        entry = {
                            "revision_id": rid,
                            "text": text,
                            "first_sender": sender,
                            "first_seen": {
                                "proposed_height": height,
                                "block_hash": block_hash,
                                "tx_index": tx_index,
                                "revision_index": revision_index,
                                "update_id": update_id,
                                "sender": sender,
                            },
                            "senders": [],
                            "occurrence_count": 0,
                            "update_ids": [],
                            "occurrences": [],
                        }
                        revision_rows[rid] = entry
                        revision_order.append(rid)
                    first_seen = entry["first_seen"]
                    is_first = entry["occurrence_count"] == 0
                    occurrence = {
                        "update_id": update_id,
                        "sender": sender,
                        "credit": ("first_sender" if is_first else
                                   "same_text_as_earlier_update"),
                        "same_text_as": None if is_first else {
                            "update_id": first_seen["update_id"],
                            "sender": first_seen["sender"],
                            "proposed_height":
                                first_seen["proposed_height"],
                            "block_hash": first_seen["block_hash"],
                            "tx_index": first_seen["tx_index"],
                        },
                        "proposed_height": height,
                        "block_hash": block_hash,
                        "tx_index": tx_index,
                        "revision_index": revision_index,
                        "activate_at_height":
                            int(parsed.activate_at_height),
                        "status": row["status"],
                        # Filled after the vote pass; votes name
                        # the whole update, not this text.
                        "votes": None,
                    }
                    entry["occurrences"].append(occurrence)
                    entry["occurrence_count"] += 1
                    if sender is not None and \
                            sender not in entry["senders"]:
                        entry["senders"].append(sender)
                    if update_id is not None and \
                            update_id not in entry["update_ids"]:
                        entry["update_ids"].append(update_id)
            elif tx_type == "consensus_rule_vote":
                parsed_vote = parse_consensus_rule_vote(tx)
                sender = tx.get("sender_pubkey")
                if parsed_vote is None:
                    malformed.append({
                        "kind": "consensus_rule_vote",
                        "height": height, "block_hash": block_hash,
                        "tx_index": tx_index,
                        "tx_hash": _tx_hash(tx),
                        "reason": "parse_consensus_rule_vote "
                                  "rejected the root fields "
                                  "(update_id not 32-byte hex)"})
                    continue
                raw_votes.append({
                    "update_id": parsed_vote.update_id.hex(),
                    "sender": sender if isinstance(sender, str)
                    else None,
                    "approve": bool(parsed_vote.approve),
                    "height": height,
                    "block_hash": block_hash,
                    "tx_index": tx_index,
                    "tx_hash": _tx_hash(tx),
                })

    # --- vote linking -------------------------------------------------
    unlinked: Dict[str, Dict[str, Any]] = {}
    for vote in raw_votes:
        target = by_update_id.get(vote["update_id"])
        if target is None:
            entry = unlinked.setdefault(vote["update_id"], {
                "update_id": vote["update_id"],
                "vote_txs": 0,
                "approving_vote_txs": 0,
                "voters": [],
                "reason": ("no canonical consensus_rule_update "
                           "in the scanned prefix derives this "
                           "update_id (unknown, orphan-fork-only, "
                           "or proposed after the as-of head)"),
            })
            entry["vote_txs"] += 1
            if vote["approve"]:
                entry["approving_vote_txs"] += 1
            if vote["sender"] is not None and \
                    vote["sender"] not in entry["voters"]:
                entry["voters"].append(vote["sender"])
            continue
        summary = target["votes"]
        summary["vote_txs"] += 1
        before = (vote["height"], vote["tx_index"]) < (
            target["proposed_height"], target["tx_index"])
        if before:
            summary["votes_before_first_proposal_txs"] += 1
        if not vote["approve"]:
            summary["non_approving_vote_txs"] += 1
            if vote["sender"] is not None and \
                    vote["sender"] not in \
                    summary["non_approving_voters"]:
                summary["non_approving_voters"].append(vote["sender"])
            continue
        summary["approving_vote_txs"] += 1
        if before or vote["sender"] is None:
            continue
        voter_row = next(
            (v for v in summary["voters"]
             if v["voter"] == vote["sender"]), None)
        if voter_row is None:
            summary["voters"].append({
                "voter": vote["sender"],
                "first_counted_vote_height": vote["height"],
                "counted_vote_txs": 1,
            })
        else:
            voter_row["counted_vote_txs"] += 1
    for row in updates:
        if not row["first_submission_of_update_id"] and \
                row["update_id"] is not None:
            continue  # filled from the first submission below
        summary = row["votes"]
        summary["voters"].sort(key=lambda v: v["voter"])
        summary["counted_approving_voters"] = [
            v["voter"] for v in summary["voters"]]
        summary["counted_approving_voter_count"] = len(
            summary["voters"])
        summary["non_approving_voters"].sort()
        counted_txs = sum(v["counted_vote_txs"]
                          for v in summary["voters"])
        summary["duplicate_approving_vote_txs"] = \
            counted_txs - len(summary["voters"])
    for row in updates:
        # Votes name the update_id, so a duplicate submission row
        # reports the same counted set as the first submission;
        # credit stays with the first sender.
        if row["update_id"] is not None and \
                not row["first_submission_of_update_id"]:
            row["votes"] = json.loads(json.dumps(
                by_update_id[row["update_id"]]["votes"]))

    # --- per-text rollup ----------------------------------------------
    revisions: List[Dict[str, Any]] = []
    for rid in revision_order:
        entry = revision_rows[rid]
        entry["senders"].sort()
        earliest_activate = min(
            o["activate_at_height"] for o in entry["occurrences"])
        counted_union = set()
        vote_txs_total = 0
        seen_updates = set()
        for occurrence in entry["occurrences"]:
            uid = occurrence["update_id"]
            summary = (by_update_id[uid]["votes"]
                       if uid in by_update_id
                       else _empty_vote_summary())
            occurrence["votes"] = {
                "vote_scope": "whole_update",
                "update_id_derivable": uid in by_update_id,
                "vote_txs": summary["vote_txs"],
                "counted_approving_voters":
                    list(summary["counted_approving_voters"]),
                "counted_approving_voter_count":
                    summary["counted_approving_voter_count"],
            }
            if uid is not None and uid not in seen_updates:
                seen_updates.add(uid)
                vote_txs_total += summary["vote_txs"]
                counted_union.update(
                    summary["counted_approving_voters"])
        entry["first_proposed_height"] = \
            entry["first_seen"]["proposed_height"]
        entry["earliest_activate_at_height"] = earliest_activate
        entry["status"] = _status(as_of, earliest_activate)
        entry["status_basis"] = (
            "earliest activate_at_height among updates carrying "
            "this exact text, compared with the as-of head; "
            "per-occurrence status is authoritative")
        entry["votes"] = {
            "vote_scope": "whole_update",
            "distinct_updates_carrying_text": len(seen_updates),
            "vote_txs_across_those_updates": vote_txs_total,
            "counted_approving_voters_union":
                sorted(counted_union),
            "counted_approving_voter_count_union":
                len(counted_union),
            "double_count_note": (
                "votes name a whole update; the same vote appears "
                "under every revision text of that update"),
        }
        revisions.append(entry)

    return {
        "status": "complete",
        "scope": (
            "canonical prefix only: orphan-fork blocks and any "
            "suffix past a height/linkage break are excluded; "
            "mempool transactions are not scanned"),
        "head": head,
        "as_of_head_height": as_of,
        "prefix": {
            "blocks_scanned": len(prefix),
            "first_height": prefix[0][0] if prefix else None,
            **prefix_info,
        },
        "update_id_derivation": dict(UPDATE_ID_DERIVATION),
        "activation_honesty": ACTIVATION_HONESTY,
        "vote_counting": dict(VOTE_COUNTING),
        "counts": {
            "update_txs": len(updates),
            "distinct_update_ids": len(by_update_id),
            "duplicate_update_submissions": sum(
                1 for r in updates
                if r["duplicate_of"] is not None),
            "revision_texts": len(revisions),
            "vote_txs": len(raw_votes),
            "unlinked_vote_txs": sum(
                e["vote_txs"] for e in unlinked.values()),
            "malformed_txs": len(malformed),
        },
        "updates": updates,
        "revisions": revisions,
        "unlinked_votes": [unlinked[k] for k in sorted(unlinked)],
        "malformed": malformed,
    }


def derive(db_module: Any = None, *,
           head_height: Optional[int] = None) -> Dict[str, Any]:
    """Attribution over this node's canonical chain.

    Reads only ``get_canonical_blocks_at_or_after_height(0)`` --
    the canonical path from the head -- so fork blocks stored in
    the ``blocks`` table never enter the scan. ``db_module`` is
    injectable for tests.
    """
    if db_module is None:
        import db as db_module
    blocks = db_module.get_canonical_blocks_at_or_after_height(0)
    out = governance_attribution(blocks or [],
                                 head_height=head_height)
    out["source"] = ("db.get_canonical_blocks_at_or_after_height(0)"
                     " (canonical path from head; fork blocks "
                     "excluded)")
    return out
