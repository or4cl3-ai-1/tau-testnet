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
    block_hash = hashlib.sha256(f"block-{number}-{prev_hash}".encode()).hexdigest()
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
            txs = [_tx(f"acct{i % 3}", i, f"always o1[t] = i1[t] + {i}.")]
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
    assert all(u["effect"] == "present_entailed" for u in rec["units"])
    assert rec["coverage_root"] != active_rules.GENESIS_ROOT
    assert rec["anchor_root"] != active_rules.GENESIS_ROOT
    assert len(rec["anchor_records"]) == 12
    # account filter
    rec_a = active_rules.get_active_rules(account="acct0")
    assert all("acct0" in u["accounts"] for u in rec_a["units"])
    assert len(rec_a["anchor_records"]) == 4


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
            "UPDATE rule_anchor_v1 SET reason='forged' WHERE tx_hash=?",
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
