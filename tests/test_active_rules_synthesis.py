"""Bounty 02 synthesis on the real node codebase.

Presence/coverage derived read-only from canonical blocks in the node
DB; attribution/outcomes from the minimal apply-time anchor. Hostile
cells: omission, duplicate-sequence attribution, altered outcome
reason, anchor tamper. No native engine needed (mock path).
"""
import hashlib
import json
import sqlite3
import threading

import pytest

import active_rules
import block as block_module
import config
import db


def _tx(account, seq, rule):
    return {
        "tx_type": "user_tx",
        "sender_pubkey": account,
        "sequence_number": seq,
        "operations": {"0": rule},
    }


def _insert_block(conn, number, prev_hash, txs):
    tx_ids = [block_module.compute_tx_hash(tx) for tx in txs]
    block_hash = hashlib.sha256(
        f"block-{number}-{prev_hash}-{tx_ids}".encode()).hexdigest()
    data = {
        "block_hash": block_hash,
        "header": {"block_number": number, "previous_hash": prev_hash},
        "transactions": txs,
        "tx_ids": tx_ids,
    }
    conn.execute(
        "INSERT INTO blocks (block_hash, block_number, previous_hash, timestamp, block_data)"
        " VALUES (?,?,?,?,?)",
        (block_hash, number, prev_hash, 1700000000 + number, json.dumps(data)),
    )
    return block_hash, tx_ids


@pytest.fixture()
def node_db(tmp_path, monkeypatch):
    path = str(tmp_path / "node.db")
    monkeypatch.setattr(config, "STRING_DB_PATH", path)
    db._db_conn = None
    db.init_db()
    active_rules.reset_cache()
    yield path
    db._db_conn = None
    active_rules.reset_cache()


def _seed_chain(path, n_blocks=12):
    conn = sqlite3.connect(path)
    prev = "0" * 64
    hashes = []
    with conn:
        for i in range(n_blocks):
            txs = [_tx(f"acct{i % 3}", i, f"always o{i + 1}[t] = i1[t] + {i}.")]
            h, ids = _insert_block(conn, i, prev, txs)
            hashes.append((h, prev, txs, ids))
            prev = h
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_hash', ?)",
            (prev,),
        )
    conn.close()
    for i, (h, p, txs, ids) in enumerate(hashes):
        active_rules.record_outcomes(h, i, p, [{
            "tx_hash": ids[0], "account": txs[0]["sender_pubkey"],
            "sequence": txs[0]["sequence_number"],
            "unit_id": active_rules.unit_id(txs[0]["operations"]["0"]),
            "outcome": "accepted", "reason": None,
        }])
    active_rules.reset_cache()
    return hashes


def test_derive_presence_and_coverage(node_db):
    _seed_chain(node_db)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert len(rec["units"]) == 12
    assert all(u["effect"] == "present_accepted" for u in rec["units"])
    assert rec["coverage_root"] != active_rules.GENESIS_ROOT
    assert rec["anchor_root"] != active_rules.GENESIS_ROOT
    assert len(rec["anchor_records"]) == 12
    # account filter
    rec_a = active_rules.get_active_rules(account="acct0")
    assert all("acct0" in u["accounts"] for u in rec_a["units"])
    assert len(rec_a["anchor_records"]) == 4


def test_record_block_imported_index_keyed_outcomes(node_db):
    """Imported block: body carries no tx_id, engine keys outcomes by
    index (tx_receipt_key). The anchor must still record accepted --
    a tx_id/tx_hash-only lookup anchors every imported rule tx
    rejected, so miner and importer views diverge at the same head."""
    import types

    rule = "always o12[t] = i1[t]."
    tx = _tx("acct-import", 0, rule)
    assert "tx_id" not in tx
    # rule_outcome resolves canonicality at query time, so the block
    # must actually be the canonical head in the DB.
    conn = sqlite3.connect(node_db)
    with conn:
        block_hash, _ids = _insert_block(conn, 1, "0" * 64, [tx])
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)",
            (block_hash,),
        )
    conn.close()
    blk = types.SimpleNamespace(
        block_hash=block_hash,
        header=types.SimpleNamespace(
            block_number=1, previous_hash="0" * 64),
        transactions=[tx],
    )
    apply_result = types.SimpleNamespace(
        outcomes=[types.SimpleNamespace(
            tx_id="0", status="applied", reason=None)],
        accepted_tx_ids=["0"],
    )
    active_rules.record_block(blk, apply_result)
    outcome = active_rules.rule_outcome(block_module.compute_tx_hash(tx))
    assert outcome["outcome"] == "accepted", outcome
    assert outcome["block_hash"] == block_hash


def test_read_path_writes_zero_bytes(node_db):
    _seed_chain(node_db)
    before = hashlib.sha256(open(node_db, "rb").read()).hexdigest()
    for _ in range(20):
        active_rules.reset_cache()
        assert active_rules.get_active_rules()["status"] == "complete"
    after = hashlib.sha256(open(node_db, "rb").read()).hexdigest()
    assert before == after


def test_omission_fails_verification(node_db):
    _seed_chain(node_db)
    rec = active_rules.get_active_rules()
    served = [u["unit_id"] for u in rec["units"]]
    assert active_rules.verify_served(served)
    assert not active_rules.verify_served(served[:-1])


def test_duplicate_sequence_attribution_exact(node_db):
    conn = sqlite3.connect(node_db)
    rule = "always o1[t] = i1[t]."
    tx_a = _tx("acctX", 7, rule)
    tx_b = dict(_tx("acctX", 7, rule), fee_limit=99)  # same acct/seq/text
    with conn:
        h, ids = _insert_block(conn, 0, "0" * 64, [tx_a, tx_b])
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_hash', ?)",
            (h,),
        )
    conn.close()
    uid = active_rules.unit_id(rule)
    active_rules.record_outcomes(h, 0, "0" * 64, [
        {"tx_hash": ids[0], "account": "acctX", "sequence": 7,
         "unit_id": uid, "outcome": "accepted", "reason": None},
        {"tx_hash": ids[1], "account": "acctX", "sequence": 7,
         "unit_id": uid, "outcome": "rejected", "reason": "duplicate_sequence"},
    ])
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert rec["duplicate_groups"] == 1
    by_hash = {r["tx_hash"]: r for r in rec["anchor_records"]}
    assert by_hash[ids[0]]["outcome"] == "accepted"
    assert by_hash[ids[1]]["outcome"] == "rejected"
    assert by_hash[ids[1]]["reason"] == "duplicate_sequence"
    assert active_rules.rule_outcome(ids[1])["reason"] == "duplicate_sequence"


def test_altered_outcome_reason_refused(node_db):
    hashes = _seed_chain(node_db, n_blocks=3)
    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute(
            "UPDATE rule_anchor_v2 SET reason='forged' WHERE tx_hash=?",
            (hashes[1][3][0],),
        )
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_mismatch"
    assert active_rules.rule_outcome(hashes[1][3][0])["status"] == "anchor_mismatch"


def test_concurrent_cold_reads_single_flight(node_db):
    _seed_chain(node_db, n_blocks=30)
    active_rules.reset_cache()
    before = active_rules._stats["derivations"]
    results = []

    def read():
        results.append(active_rules.get_active_rules()["status"])

    threads = [threading.Thread(target=read) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == ["complete"] * 16
    assert active_rules._stats["derivations"] - before == 1


def test_no_inactive_label_exists(node_db):
    _seed_chain(node_db, n_blocks=2)
    rec = active_rules.get_active_rules()
    assert "inactive" not in json.dumps(rec)


def test_rpc_command_envelope(node_db):
    _seed_chain(node_db, n_blocks=2)
    from commands import getactiverules

    resp = json.loads(getactiverules.execute("getactiverules", container=None))
    assert resp["status"] == "ok"
    assert resp["data"]["status"] == "complete"
    bad = json.loads(getactiverules.execute("getactiverules a b", container=None))
    assert bad["status"] == "error"


def _anchor_accepted(block_hash, number, prev_hash, tx, tx_hash):
    active_rules.record_outcomes(block_hash, number, prev_hash, [{
        "tx_hash": tx_hash, "account": tx["sender_pubkey"],
        "sequence": tx["sequence_number"],
        "unit_id": active_rules.unit_id(tx["operations"]["0"]),
        "outcome": "accepted", "reason": None,
    }])


def _set_head(path, block_hash):
    conn = sqlite3.connect(path)
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)", (block_hash,))
    conn.close()
    active_rules.reset_cache()


def test_displacement_is_candidate_only_never_inactive(node_db):
    """andrei-idni's probe: o26=7 && o27=9, later o26=3. Partial
    displacement may be named as a candidate; the earlier unit stays
    present with effect unknown -- never inactive/replaced unproven."""
    rule_a = "always o26[t] = 7 && o27[t] = 9."
    rule_b = "always o26[t] = 3."
    tx_a, tx_b = _tx("acctD", 0, rule_a), _tx("acctD", 1, rule_b)
    conn = sqlite3.connect(node_db)
    with conn:
        h0, ids0 = _insert_block(conn, 0, "0" * 64, [tx_a])
        h1, ids1 = _insert_block(conn, 1, h0, [tx_b])
    conn.close()
    _anchor_accepted(h0, 0, "0" * 64, tx_a, ids0[0])
    _anchor_accepted(h1, 1, h0, tx_b, ids1[0])
    _set_head(node_db, h1)

    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    by_text = {u["rule_text"]: u for u in rec["units"]}
    assert set(by_text) == {rule_a, rule_b}  # both still present
    earlier, later = by_text[rule_a], by_text[rule_b]
    assert earlier["outputs"] == ["o26", "o27"]
    assert earlier["effect"] == "present_effect_unknown"
    assert earlier["displacement_candidates"] == [{
        "candidate_unit_id": later["unit_id"],
        "shared_outputs": ["o26"],  # o27 is not displaced even as candidate
        "status": "candidate_only_unproven",
    }]
    assert later["effect"] == "present_accepted"
    assert later["displacement_candidates"] == []
    blob = json.dumps(rec)
    assert "inactive" not in blob and "replaced" not in blob
    assert {u["effect"] for u in rec["units"]} <= {
        "proven_effective", "present_accepted", "present_effect_unknown"}
    assert "proven_effective" not in blob  # no witness, never claimed


def test_reorg_head_switch_ignores_fork_anchor_rows(node_db):
    tx_common = _tx("acctR", 0, "always o1[t] = i1[t].")
    tx_a = _tx("acctR", 1, "always o2[t] = i1[t].")
    tx_b = _tx("acctR", 1, "always o3[t] = i1[t].")
    conn = sqlite3.connect(node_db)
    with conn:
        h0, ids0 = _insert_block(conn, 0, "0" * 64, [tx_common])
        ha, idsa = _insert_block(conn, 1, h0, [tx_a])
        hb, idsb = _insert_block(conn, 1, h0, [tx_b])
    conn.close()
    _anchor_accepted(h0, 0, "0" * 64, tx_common, ids0[0])
    _anchor_accepted(ha, 1, h0, tx_a, idsa[0])
    _anchor_accepted(hb, 1, h0, tx_b, idsb[0])

    _set_head(node_db, ha)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert {u["rule_text"] for u in rec["units"]} == {
        tx_common["operations"]["0"], tx_a["operations"]["0"]}
    assert {r["tx_hash"] for r in rec["anchor_records"]} == {ids0[0], idsa[0]}
    assert active_rules.rule_outcome(idsa[0])["outcome"] == "accepted"
    assert active_rules.rule_outcome(idsb[0]) is None  # fork row ignored

    _set_head(node_db, hb)  # reorg: canonicality resolved at query time
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert {u["rule_text"] for u in rec["units"]} == {
        tx_common["operations"]["0"], tx_b["operations"]["0"]}
    assert {r["tx_hash"] for r in rec["anchor_records"]} == {ids0[0], idsb[0]}
    assert active_rules.rule_outcome(idsb[0])["outcome"] == "accepted"
    assert active_rules.rule_outcome(idsa[0]) is None

    _set_head(node_db, ha)  # switch back: fork rows were ignored, not cleaned
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert {r["tx_hash"] for r in rec["anchor_records"]} == {ids0[0], idsa[0]}


def test_restore_rebuild_without_anchor_tables(node_db):
    """Restore/rebuild: presence is re-derived from canonical blocks
    alone; attribution that only the anchor held is honestly absent,
    never fabricated."""
    hashes = _seed_chain(node_db, n_blocks=3)
    before = active_rules.get_active_rules()
    assert before["status"] == "complete" and len(before["anchor_records"]) == 3

    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute("DROP TABLE rule_anchor_v2")
        conn.execute("DROP TABLE rule_anchor_blocks_v2")
    conn.close()
    active_rules.reset_cache()

    rec = active_rules.get_active_rules()
    # Presence re-derived, attribution gone. The watermark row
    # survives the table drop and is read independently (round-3
    # issue 2): activation was at block 0, so these blocks are
    # anchor_incomplete with attribution none -- NOT fully legacy.
    assert rec["status"] == "anchor_incomplete"
    assert rec["attribution"] == "none"
    assert len(rec["missing_anchor_blocks"]) == 3
    assert rec["anchor_coverage"] == {
        "anchor_since_block": 0, "pre_anchor_blocks": 0}
    assert len(rec["units"]) == 3
    assert all(u["effect"] == "present_effect_unknown"
               for u in rec["units"])
    assert rec["coverage_root"] == before["coverage_root"]
    assert rec["anchor_records"] == []
    assert rec["anchor_root"] == active_rules.GENESIS_ROOT
    assert active_rules.rule_outcome(hashes[0][3][0]) is None


def _miner_duplicate_sequence_round(monkeypatch, persist):
    """Drive the real createblock disposition with a duplicate-sequence
    pair: one accepted into the block, one rejected by apply. Only
    engine verdicts are stubbed (apply outcomes, header check,
    eligibility); mempool reservation, the real
    chain_state.process_new_block durable commit and its anchor hook,
    disposition, dropped recording and miner-rejected capture are the
    real code paths."""
    import time
    import types

    import chain_state
    from commands import createblock
    from consensus.engine import (
        ApplyBlockResult, TauConsensusEngine, TransactionOutcome)
    from consensus.state import TauStateSnapshot

    rule = "always o1[t] = i1[t]."
    sender = "a" * 96
    txs = []
    for fee in (100, 1):
        tx = {
            "tx_type": "user_tx", "sender_pubkey": sender,
            "sequence_number": 7,
            "expiration_time": int(time.time()) + 3600,
            "expire_at_height": 5000,
            "operations": {"0": rule}, "fee_limit": fee,
        }
        txs.append(tx)
        db.add_mempool_tx(json.dumps(tx), block_module.compute_tx_hash(tx),
                          int(time.time() * 1000), fee_limit=fee)
    hash_a, hash_b = (block_module.compute_tx_hash(tx) for tx in txs)

    def _apply(self, snapshot, blk, *args, **kwargs):
        return ApplyBlockResult(
            next_snapshot=TauStateSnapshot(
                state_hash="a" * 64, tau_bytes=b"",
                metadata={
                    "source": "test",
                    "balances": dict(chain_state._balances),
                    "sequence_numbers": dict(chain_state._sequence_numbers),
                    "lifecycle_manager": chain_state._lifecycle_manager,
                    "consensus_rules_state": chain_state._consensus_rules_state,
                    "active_consensus_id": chain_state._active_consensus_id,
                }),
            outcomes=[
                TransactionOutcome(tx_id=hash_a, status="applied"),
                TransactionOutcome(tx_id=hash_b, status="invalid",
                                   reason="duplicate_sequence",
                                   receipt_logs=["sequence already used"]),
            ],
            accepted_tx_ids=[hash_a], skipped_tx_ids=[],
            invalid_tx_ids=[hash_b], governance_changes={}, mempool_hints={},
        )

    if not persist:
        # Failed-persist round: ingestion refuses the block, so the
        # real commit hook never runs and nothing anchors/drops.
        monkeypatch.setattr(chain_state, "process_new_block",
                            lambda blk: False)
    # persist=True: no ingestion stub at all -- the real
    # chain_state.process_new_block runs, including the durable
    # commit and the active_rules anchor hook after it.

    monkeypatch.setattr(TauConsensusEngine, "apply_block", _apply)
    # Header/proof verdict is the engine's; stub only that, so the
    # real process_new_block commit path and anchor hook run.
    monkeypatch.setattr(TauConsensusEngine, "verify_block_header",
                        lambda *a, **k: True)
    monkeypatch.setattr(TauConsensusEngine, "query_eligibility",
                        lambda *a, **k: True)
    active_rules.reset_cache()
    result = createblock.create_block_from_mempool()
    return result, hash_a, hash_b


def test_miner_rejected_tx_anchored_via_createblock(node_state, monkeypatch):
    result, hash_a, hash_b = _miner_duplicate_sequence_round(
        monkeypatch, persist=True)
    assert "block_hash" in result, result

    # Rejected tx never entered the block, yet its exact verdict is
    # anchored (merged with the accepted record under one root).
    outcome_b = active_rules.rule_outcome(hash_b)
    assert outcome_b["outcome"] == "rejected"
    assert outcome_b["reason"] == "duplicate_sequence"
    assert outcome_b["block_hash"] == result["block_hash"]
    assert active_rules.rule_outcome(hash_a)["outcome"] == "accepted"

    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"  # merged anchor root verifies
    by_hash = {r["tx_hash"]: r for r in rec["anchor_records"]}
    assert by_hash[hash_a]["outcome"] == "accepted"
    assert by_hash[hash_b]["outcome"] == "rejected"
    assert by_hash[hash_b]["reason"] == "duplicate_sequence"

    # gettxstatus serves it on the dropped path too.
    import types
    from commands import gettxstatus
    resp = json.loads(gettxstatus.execute(
        f"gettxstatus {hash_b}", types.SimpleNamespace(db=db)))
    assert resp["data"]["status"] == "rejected"
    assert resp["data"]["rule_outcome"]["reason"] == "duplicate_sequence"


def test_miner_rejected_not_anchored_when_block_fails_to_persist(
        node_state, monkeypatch):
    """The verdict is relative to the parent state: a block that never
    lands anchors nothing and drops nothing."""
    result, hash_a, hash_b = _miner_duplicate_sequence_round(
        monkeypatch, persist=False)
    assert "block_hash" not in result, result
    assert active_rules.rule_outcome(hash_b) is None
    assert db.get_dropped_tx(hash_b) is None
    assert db.get_mempool_entry(hash_b) is not None


def test_missing_anchor_row_is_labelled_partial_never_complete(node_db):
    """Review issue 1: a canonical block with rule txs but no anchor
    row (failed capture / crash after persist / pre-feature block)
    must not serve as complete."""
    hashes = _seed_chain(node_db, n_blocks=3)
    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute("DELETE FROM rule_anchor_v2 WHERE block_hash=?",
                     (hashes[1][0],))
        conn.execute("DELETE FROM rule_anchor_blocks_v2 WHERE block_hash=?",
                     (hashes[1][0],))
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_incomplete"
    assert hashes[1][0] in rec["missing_anchor_blocks"]
    assert len(rec["units"]) == 3  # presence still derived, labelled
    assert not active_rules.verify_served(
        [u["unit_id"] for u in rec["units"]])


def test_rejected_only_unit_not_present_accepted(node_db):
    """Review issue 3: a unit whose only committed occurrence was
    rejected must not read present_accepted."""
    rule = "always o5[t] = i1[t]."
    tx = _tx("acctZ", 0, rule)
    conn = sqlite3.connect(node_db)
    with conn:
        h, ids = _insert_block(conn, 0, "0" * 64, [tx])
    conn.close()
    active_rules.record_outcomes(h, 0, "0" * 64, [{
        "tx_hash": ids[0], "account": "acctZ", "sequence": 0,
        "unit_id": active_rules.unit_id(rule),
        "outcome": "rejected", "reason": "invalid_rule",
    }])
    _set_head(node_db, h)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    (unit,) = rec["units"]
    assert unit["effect"] == "present_effect_unknown"
    assert unit["outcome_summary"] == {
        "accepted": 0, "rejected": 1, "unknown": 0}
    assert rec["anchor_records"][0]["outcome"] == "rejected"


def test_merge_after_child_anchor_does_not_break_chain(node_db):
    """Review issue 4: miner-rejected merge rewriting a block's root
    after a child anchored must not refuse every read."""
    tx0 = _tx("acctM", 0, "always o1[t] = i1[t].")
    tx1 = _tx("acctM", 1, "always o2[t] = i1[t].")
    conn = sqlite3.connect(node_db)
    with conn:
        h0, ids0 = _insert_block(conn, 0, "0" * 64, [tx0])
        h1, ids1 = _insert_block(conn, 1, h0, [tx1])
    conn.close()
    _anchor_accepted(h0, 0, "0" * 64, tx0, ids0[0])   # first pass
    _anchor_accepted(h1, 1, h0, tx1, ids1[0])          # child anchors
    # second pass: miner-rejected merge into block 0 rewrites its root
    active_rules.record_outcomes(h0, 0, "0" * 64, [{
        "tx_hash": "f" * 64, "account": "acctM", "sequence": 0,
        "unit_id": active_rules.unit_id(tx0["operations"]["0"]),
        "outcome": "rejected", "reason": "duplicate_sequence",
    }])
    _set_head(node_db, h1)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete", rec
    assert len(rec["anchor_records"]) == 3


def test_displacement_symmetric_equality_detected(node_db):
    """Review issue 5: `i1[t] = o26[t]` assigns o26 just as
    `o26[t] = i1[t]` does; displacement candidacy must see it."""
    rule_a = "always o26[t] = 7 && o27[t] = 9."
    rule_b = "always i1[t] = o26[t]."
    tx_a, tx_b = _tx("acctS", 0, rule_a), _tx("acctS", 1, rule_b)
    conn = sqlite3.connect(node_db)
    with conn:
        h0, ids0 = _insert_block(conn, 0, "0" * 64, [tx_a])
        h1, ids1 = _insert_block(conn, 1, h0, [tx_b])
    conn.close()
    _anchor_accepted(h0, 0, "0" * 64, tx_a, ids0[0])
    _anchor_accepted(h1, 1, h0, tx_b, ids1[0])
    _set_head(node_db, h1)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    by_text = {u["rule_text"]: u for u in rec["units"]}
    assert by_text[rule_b]["outputs"] == ["o26"]
    assert by_text[rule_a]["effect"] == "present_effect_unknown"
    assert by_text[rule_a]["displacement_candidates"][0][
        "shared_outputs"] == ["o26"]


def _seed_prehook_chain(path, n_blocks=5):
    """Canonical chain with rule txs, no anchor capture at all
    (node upgraded after these blocks committed)."""
    conn = sqlite3.connect(path)
    prev = "0" * 64
    hashes = []
    with conn:
        for i in range(n_blocks):
            txs = [_tx(f"acct{i % 2}", i, f"always o{i + 1}[t] = i1[t] + {i}.")]
            h, ids = _insert_block(conn, i, prev, txs)
            hashes.append((h, prev, txs, ids))
            prev = h
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)", (prev,))
    conn.close()
    active_rules.reset_cache()
    return hashes


def test_prehook_chain_labelled_legacy_not_missing(node_db):
    """Round-2 issue 1: pre-hook blocks are pre_anchor/legacy, not
    missing; view usable, attribution honestly absent."""
    _seed_prehook_chain(node_db, n_blocks=5)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete", rec
    assert rec["missing_anchor_blocks"] == []
    cov = rec["anchor_coverage"]
    assert cov["pre_anchor_blocks"] == 5
    assert cov["anchor_since_block"] is None
    assert len(rec["units"]) == 5
    assert all(u["effect"] == "present_effect_unknown"
               for u in rec["units"])  # outcomes genuinely unknown


def test_prehook_then_anchored_watermark(node_db):
    """Blocks before activation watermark legacy; anchored after."""
    hashes = _seed_prehook_chain(node_db, n_blocks=3)
    conn = sqlite3.connect(node_db)
    tx = _tx("acctN", 9, "always o9[t] = i1[t].")
    with conn:
        h3, ids3 = _insert_block(conn, 3, hashes[-1][0], [tx])
    conn.close()
    _anchor_accepted(h3, 3, hashes[-1][0], tx, ids3[0])
    _set_head(node_db, h3)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete", rec
    assert rec["anchor_coverage"]["anchor_since_block"] == 3
    assert rec["anchor_coverage"]["pre_anchor_blocks"] == 3
    by_text = {u["rule_text"]: u for u in rec["units"]}
    assert by_text["always o9[t] = i1[t]."]["effect"] == "present_accepted"


def test_incomplete_derivation_cached_single_flight(node_db):
    """Round-2 issue 1: stable anchor_incomplete derivations cache
    per head; concurrent reads share one derivation."""
    hashes = _seed_chain(node_db, n_blocks=10)
    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute("DELETE FROM rule_anchor_v2 WHERE block_hash=?",
                     (hashes[5][0],))
        conn.execute("DELETE FROM rule_anchor_blocks_v2 WHERE block_hash=?",
                     (hashes[5][0],))
    conn.close()
    active_rules.reset_cache()
    before = active_rules._stats["derivations"]
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(
            active_rules.get_active_rules()["status"]))
        for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == ["anchor_incomplete"] * 16
    assert active_rules._stats["derivations"] - before == 1


def test_anchor_parent_hash_checked_against_canonical(node_db):
    """Round-2 issue 2: stored parent_hash must match canonical
    previous_hash, not just verify against itself."""
    hashes = _seed_chain(node_db, n_blocks=3)
    conn = sqlite3.connect(node_db)
    with conn:
        # Rewrite block 1's anchor row with a forged parent and a
        # root recomputed to match it (self-consistent, wrong parent).
        rows = conn.execute(
            "SELECT record_digest FROM rule_anchor_v2 WHERE block_hash=?",
            (hashes[1][0],)).fetchall()
        forged_root = active_rules._h(
            "f" * 64, hashes[1][0], *[r[0] for r in rows])
        conn.execute(
            "UPDATE rule_anchor_blocks_v2 SET parent_hash=?, anchor_root=?"
            " WHERE block_hash=?", ("f" * 64, forged_root, hashes[1][0]))
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_mismatch", rec


def test_anchor_root_folds_across_blocks(node_db):
    """Round-2 issue 2: served anchor_root is a fold over per-block
    roots in canonical order (hash-chained), not just the last one."""
    hashes = _seed_chain(node_db, n_blocks=3)
    rec = active_rules.get_active_rules()
    conn = sqlite3.connect(node_db)
    conn.row_factory = sqlite3.Row
    roots = [conn.execute(
        "SELECT anchor_root FROM rule_anchor_blocks_v2 WHERE block_hash=?",
        (h,)).fetchone()["anchor_root"] for h, *_ in hashes]
    conn.close()
    fold = active_rules.GENESIS_ROOT
    for (h, *_), root in zip(hashes, roots):
        fold = active_rules._h(fold, h, root)
    assert rec["anchor_root"] == fold
    assert rec["anchor_root"] != roots[-1]


def test_anchor_write_failure_block_still_commits(node_state, monkeypatch):
    """Round-2 issue 3: anchor write fails during real commit; block
    stays committed, read labelled anchor_incomplete."""
    def boom(*a, **k):
        raise RuntimeError("anchor disk full")
    monkeypatch.setattr(active_rules, "_record_outcomes_locked", boom)
    result, hash_a, hash_b = _miner_duplicate_sequence_round(
        monkeypatch, persist=True)
    assert "block_hash" in result, result  # commit not blocked
    assert db.get_canonical_head()["block_hash"] == result["block_hash"]
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_incomplete", rec
    assert result["block_hash"] in rec["missing_anchor_blocks"]


def test_anchor_write_invalidates_cached_incomplete_read(node_db):
    """Round-3 issue 1: read between head moving and anchor hook
    writing caches anchor_incomplete; the anchor write must
    invalidate so the next read self-heals without manual reset."""
    hashes = _seed_chain(node_db, n_blocks=2)
    conn = sqlite3.connect(node_db)
    tx = _tx("acctC", 5, "always o7[t] = i1[t].")
    with conn:
        h2, ids2 = _insert_block(conn, 2, hashes[-1][0], [tx])
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)", (h2,))
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()  # head moved, hook not yet run
    assert rec["status"] == "anchor_incomplete"
    assert h2 in rec["missing_anchor_blocks"]
    _anchor_accepted(h2, 2, hashes[-1][0], tx, ids2[0])  # hook lands
    rec = active_rules.get_active_rules()  # no manual reset
    assert rec["status"] == "complete", rec
    assert ids2[0] in {r["tx_hash"] for r in rec["anchor_records"]}


def test_miner_merge_invalidates_cached_read(node_db):
    """Round-3 issue 1, merge pass: cached read must not hide a
    miner-rejected record merged after it."""
    hashes = _seed_chain(node_db, n_blocks=2)
    rec = active_rules.get_active_rules()
    assert len(rec["anchor_records"]) == 2
    h, prev, txs, ids = hashes[-1]
    active_rules.record_outcomes(h, 1, prev, [{
        "tx_hash": "e" * 64, "account": "acct0", "sequence": 1,
        "unit_id": active_rules.unit_id(txs[0]["operations"]["0"]),
        "outcome": "rejected", "reason": "duplicate_sequence",
    }])
    rec = active_rules.get_active_rules()  # no manual reset
    assert "e" * 64 in {r["tx_hash"] for r in rec["anchor_records"]}


def test_anchor_table_drop_with_meta_present_is_incomplete(node_db):
    """Round-3 issue 2: meta row read independently; dropping anchor
    tables after activation must not read as fully legacy complete."""
    _seed_chain(node_db, n_blocks=3)  # watermark = 0
    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute("DROP TABLE rule_anchor_v2")
        conn.execute("DROP TABLE rule_anchor_blocks_v2")
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_incomplete", rec
    assert rec["anchor_coverage"]["anchor_since_block"] == 0
    assert rec["anchor_coverage"]["pre_anchor_blocks"] == 0
    assert len(rec["missing_anchor_blocks"]) == 3
    assert rec["attribution"] == "none"


def test_meta_lost_while_anchors_exist_refused(node_db):
    """Round-3 issue 2: no MIN(block_number) inference; watermark
    lost while anchors exist is a labelled refusal."""
    _seed_chain(node_db, n_blocks=3)
    conn = sqlite3.connect(node_db)
    with conn:
        conn.execute("DELETE FROM rule_anchor_meta_v2")
    conn.close()
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_mismatch", rec
    assert "watermark" in rec["detail"]


def test_failed_first_watermark_write_block_not_legacy(node_db, monkeypatch):
    """Round-3 issue 2: first capture attempt fails entirely
    (watermark + anchor), next block anchors; the failed block is
    anchor_incomplete, never legacy."""
    hashes = _seed_prehook_chain(node_db, n_blocks=2)
    h0, prev0, txs0, ids0 = hashes[0]
    h1, prev1, txs1, ids1 = hashes[1]
    monkeypatch.setattr(active_rules, "_ensure_watermark",
                        lambda n: (_ for _ in ()).throw(OSError("disk")))
    monkeypatch.setattr(active_rules, "_record_outcomes_locked",
                        lambda *a, **k: None)
    # record_outcomes must survive both failing (best effort)
    active_rules.record_outcomes(h0, 0, prev0, [{
        "tx_hash": ids0[0], "account": txs0[0]["sender_pubkey"],
        "sequence": 0,
        "unit_id": active_rules.unit_id(txs0[0]["operations"]["0"]),
        "outcome": "accepted", "reason": None}])
    monkeypatch.undo()
    _anchor_accepted(h1, 1, prev1, txs1[0], ids1[0])
    rec = active_rules.get_active_rules()
    assert rec["status"] == "anchor_incomplete", rec
    assert h0 in rec["missing_anchor_blocks"]
    assert rec["anchor_coverage"]["anchor_since_block"] == 0
    assert rec["anchor_coverage"]["pre_anchor_blocks"] == 0


def test_attribution_field_none_partial_full(node_db):
    """Round-3 issue 3: client can tell attribution absent/partial/
    full without inspecting coverage internals."""
    hashes = _seed_prehook_chain(node_db, n_blocks=2)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    assert rec["attribution"] == "none"
    h1, prev1, txs1, ids1 = hashes[1]
    _anchor_accepted(h1, 1, prev1, txs1[0], ids1[0])
    rec = active_rules.get_active_rules()
    assert rec["attribution"] == "partial"
    h0, prev0, txs0, ids0 = hashes[0]
    _anchor_accepted(h0, 0, prev0, txs0[0], ids0[0])
    rec = active_rules.get_active_rules()
    assert rec["attribution"] == "full"


def test_anchor_hook_does_not_wait_on_slow_derive(node_db, monkeypatch):
    """Round-4 issue 1: invalidation must not take the derive lock.

    A slow RPC derive holds _lock for its whole pass; the anchor hook
    runs in the block-commit path and must complete without waiting
    on readers. The stale in-flight result must be neither cached
    nor served after the generation bump: the reader re-derives.
    """
    import time as _time
    _seed_chain(node_db, n_blocks=2)
    started = threading.Event()
    release = threading.Event()
    calls = []

    def slow_then_fresh(deadline_ms):
        calls.append(1)
        if len(calls) == 1:
            started.set()
            release.wait(timeout=10)
            return {"status": "anchor_incomplete", "units": [],
                    "anchor_records": [], "missing_anchor_blocks": ["x"]}
        return {"status": "complete", "units": [], "anchor_records": []}

    monkeypatch.setattr(active_rules, "_derive", slow_then_fresh)
    result = {}
    reader = threading.Thread(
        target=lambda: result.update(active_rules.get_active_rules()))
    reader.start()
    assert started.wait(timeout=5)
    t0 = _time.monotonic()
    active_rules._invalidate_cache()  # what the commit-path hook calls
    hook_s = _time.monotonic() - t0
    release.set()
    reader.join(timeout=10)
    assert hook_s < 0.5, f"hook waited {hook_s:.2f}s on reader"
    # Stale anchor_incomplete neither served nor cached: re-derived.
    assert result["status"] == "complete"
    assert len(calls) == 2
    assert active_rules.get_active_rules()["status"] == "complete"
    assert len(calls) == 2  # second read served from cache


def test_rule_outcome_does_not_load_whole_chain(node_db, monkeypatch):
    """Round-4 issue 3: gettxstatus polling must not load the whole
    canonical chain per call. Indexed row lookup + canonicality
    check only; fork rows still ignored."""
    hashes = _seed_chain(node_db, n_blocks=3)
    tx_hash = hashes[1][3][0]

    def boom(*a, **k):
        raise AssertionError("whole-chain load in rule_outcome")

    monkeypatch.setattr(db, "get_canonical_blocks_at_or_after_height", boom)
    out = active_rules.rule_outcome(tx_hash)
    assert out is not None and out["outcome"] == "accepted"
    assert out["block_hash"] == hashes[1][0]
    assert active_rules.rule_outcome("f" * 64) is None


def test_refusal_negative_cached_queued_readers_share_derive(node_db, monkeypatch):
    _seed_chain(node_db, n_blocks=4)
    calls = {"n": 0}
    real_derive = active_rules._derive

    def deadline_derive(deadline_ms):
        calls["n"] += 1
        return {"status": "deadline_exceeded"}

    monkeypatch.setattr(active_rules, "_derive", deadline_derive)
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(active_rules.get_active_rules()))
        for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(r["status"] == "deadline_exceeded" for r in results)
    assert calls["n"] == 1  # negative cache: one derive, not eight
    # Round-6: no TTL stall pattern. Even long past any TTL, the
    # same head+generation serves the cached refusal without another
    # full-deadline derive; only a head/generation change retries.
    active_rules._refusal_cache["expires"] = 0.0
    assert active_rules.get_active_rules()["status"] == "deadline_exceeded"
    assert calls["n"] == 1
    active_rules._invalidate_cache()  # anchor write: generation bump
    assert active_rules.get_active_rules()["status"] == "deadline_exceeded"
    assert calls["n"] == 2  # retried exactly once after the bump


def test_mismatch_refusal_keeps_short_ttl(node_db, monkeypatch):
    """Round-6 counterpart: mismatch refusals can clear on repair,
    so they keep the short TTL and retry after expiry."""
    _seed_chain(node_db, n_blocks=4)
    calls = {"n": 0}

    def mismatch_derive(deadline_ms):
        calls["n"] += 1
        return {"status": "anchor_mismatch"}

    monkeypatch.setattr(active_rules, "_derive", mismatch_derive)
    assert active_rules.get_active_rules()["status"] == "anchor_mismatch"
    assert active_rules.get_active_rules()["status"] == "anchor_mismatch"
    assert calls["n"] == 1
    active_rules._refusal_cache["expires"] = 0.0  # TTL elapsed
    assert active_rules.get_active_rules()["status"] == "anchor_mismatch"
    assert calls["n"] == 2


def test_is_canonical_agrees_with_db_multi_fork(node_db):
    conn = sqlite3.connect(node_db)
    blocks = []  # (hash, number)
    with conn:
        prev = "0" * 64
        for i in range(6):
            h, _ = _insert_block(conn, i, prev, [])
            blocks.append((h, i))
            prev = h
        # Fork from block 2, longer than canonical.
        fork_prev = blocks[2][0]
        for i in range(3, 9):
            h, _ = _insert_block(conn, i, fork_prev, [_tx("fork", i, "always o9[t] = i1[t].")])
            blocks.append((h, i))
            fork_prev = h
        head_hash, head_number = blocks[5]
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_hash', ?)",
            (head_hash,))
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value) VALUES ('canonical_head_number', ?)",
            (str(head_number),))
    conn.close()
    read = sqlite3.connect(f"file:{node_db}?mode=ro", uri=True)
    try:
        # Round-6: also agree with the function _derive actually
        # uses to load the canonical chain, not only
        # get_canonical_confirmation.
        derive_set = {b["block_hash"] for b in
                      db.get_canonical_blocks_at_or_after_height(0)}
        for block_hash, number in blocks:
            expected, _ = db.get_canonical_confirmation(block_hash, number)
            assert active_rules._is_canonical(read, block_hash, number) == expected, (
                block_hash, number)
            assert active_rules._is_canonical(read, block_hash, number) == \
                (block_hash in derive_set), (block_hash, number)
    finally:
        read.close()


def test_displacement_candidates_labelled_non_exhaustive(node_db):
    _seed_chain(node_db, n_blocks=3)
    rec = active_rules.get_active_rules()
    assert rec["status"] == "complete"
    for unit in rec["units"]:
        assert unit["candidates_exhaustive"] is False
