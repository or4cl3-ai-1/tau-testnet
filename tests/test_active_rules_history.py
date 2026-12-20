"""Header-checked historical active-rules registry (mock path).

Real Block.create headers (hash recomputes, merkle commits to the
body) plus a real-genesis-shaped block 0 (empty body, all-zero
merkle root). Hostile cells: fork target, forged header/body in the
prefix and in the suffix, column linkage tamper, anchor digest /
root / parent tamper, a fully recomputed anchor record that
disagrees with the header-committed body, missing anchor, lost
watermark. Every refusal must serve zero units. No native engine.
"""
import hashlib
import json
import pathlib
import sqlite3

import pytest

import active_rules
import active_rules_history
import block as block_module
import config
import db

ZERO = "0" * 64
RULE_A = "always o1[t] = i1[t]."
RULE_B = "always o2[t] = i1[t]."
RULE_C = "always o1[t] = i1[t] + 1."
RULE_D = "always o3[t] = i1[t]."
RULE_E = "always o2[t] = i1[t] + 2."
RULE_F = "always o9[t] = i1[t]."  # miner-rejected, never in a block


def _tx(account, seq, rule=None):
    return {
        "tx_type": "user_tx",
        "sender_pubkey": account,
        "sequence_number": seq,
        "operations": {"0": rule} if rule else {"1": "transfer"},
    }


def _state(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _genesis_data():
    header = block_module.BlockHeader(
        block_number=0, previous_hash=ZERO, timestamp=0,
        merkle_root=ZERO, proposer_pubkey="00" * 48,
        state_hash=_state("genesis-state"))
    return {
        "header": header.to_dict(),
        "transactions": [],
        "block_hash": block_module.sha256_hex(header.canonical_bytes()),
        "consensus_proof": None,
        "tx_ids": [],
    }


def _block_data(number, prev_hash, txs):
    blk = block_module.Block.create(
        number, prev_hash, txs, "ab" * 48,
        state_hash=_state("state-%d" % number),
        timestamp=1700000000 + number)
    return blk.to_dict()


def _insert(conn, data):
    header = data["header"]
    conn.execute(
        "INSERT INTO blocks (block_hash, block_number, previous_hash,"
        " timestamp, block_data) VALUES (?,?,?,?,?)",
        (data["block_hash"], header["block_number"],
         header["previous_hash"], header["timestamp"], json.dumps(data)))
    return data["block_hash"]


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


def _seed_chain(path, anchor=True):
    """Blocks 0..4; rules A..E as above, F miner-rejected at block 2."""
    spec = [
        ([], []),
        ([_tx("acct0", 0, RULE_A)], ["accepted"]),
        ([_tx("acct1", 0, RULE_B), _tx("acct9", 0)], ["accepted"]),
        ([_tx("acct0", 1, RULE_C), _tx("acct2", 0, RULE_D)],
         ["accepted", "rejected"]),
        ([_tx("acct1", 1, RULE_E)], ["accepted"]),
    ]
    blocks = []
    conn = sqlite3.connect(path)
    with conn:
        data = _genesis_data()
        prev = _insert(conn, data)
        blocks.append(data)
        for number in range(1, 5):
            data = _block_data(number, prev, spec[number][0])
            prev = _insert(conn, data)
            blocks.append(data)
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)", (prev,))
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_number', '4')")
    conn.close()
    if anchor:
        for number, data in enumerate(blocks):
            outcomes = iter(spec[number][1])
            records = []
            for tx in data["transactions"]:
                text = active_rules.rule_text_of(tx)
                if text is None:
                    continue
                outcome = next(outcomes)
                records.append({
                    "tx_hash": block_module.compute_tx_hash(tx),
                    "account": tx["sender_pubkey"],
                    "sequence": tx["sequence_number"],
                    "unit_id": active_rules.unit_id(text),
                    "outcome": outcome,
                    "reason": "engine_rejected"
                    if outcome == "rejected" else None,
                })
            active_rules.record_outcomes(
                data["block_hash"], number,
                data["header"]["previous_hash"], records)
        # Miner-rejected F merges into block 2's anchor, second pass.
        tx_f = _tx("acct3", 0, RULE_F)
        active_rules.record_outcomes(
            blocks[2]["block_hash"], 2,
            blocks[2]["header"]["previous_hash"], [{
                "tx_hash": block_module.compute_tx_hash(tx_f),
                "account": "acct3", "sequence": 0,
                "unit_id": active_rules.unit_id(RULE_F),
                "outcome": "rejected", "reason": "miner_rejected",
            }])
    active_rules.reset_cache()
    return blocks


def _sql(path, statement, params=()):
    conn = sqlite3.connect(path)
    with conn:
        conn.execute(statement, params)
    conn.close()


def _tamper_block_data(path, block_hash, mutate):
    conn = sqlite3.connect(path)
    row = conn.execute(
        "SELECT block_data FROM blocks WHERE block_hash=?",
        (block_hash,)).fetchone()
    data = json.loads(row[0])
    mutate(data)
    with conn:
        conn.execute(
            "UPDATE blocks SET block_data=? WHERE block_hash=?",
            (json.dumps(data), block_hash))
    conn.close()


def _unit_ids(record):
    return {u["unit_id"] for u in record["units"]}


def _by_rule(record):
    return {u["rule_text"]: u for u in record["units"]}


def _assert_refusal(record, status):
    assert record["status"] == status, record
    assert record["units"] == []
    assert record["anchor_records"] == []


# --- served answers ---------------------------------------------------

def test_as_of_height_prefix_only(node_db):
    blocks = _seed_chain(node_db)
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    assert rec["status"] == "complete", rec
    assert rec["attribution"] == "full"
    assert _unit_ids(rec) == {active_rules.unit_id(RULE_A),
                              active_rules.unit_id(RULE_B)}
    units = _by_rule(rec)
    # C (block 3, shares o1) and E (block 4, shares o2) are after the
    # target: they must not displace or colour the as-of answer.
    assert units[RULE_A]["effect"] == "present_accepted"
    assert units[RULE_B]["effect"] == "present_accepted"
    assert units[RULE_A]["displacement_candidates"] == []
    # Miner-rejected F is an anchor record, never a unit.
    assert len(rec["anchor_records"]) == 3
    assert {r["reason"] for r in rec["anchor_records"]} >= {"miner_rejected"}
    # Target header state_hash, with the honest note.
    assert rec["as_of"]["block_hash"] == blocks[2]["block_hash"]
    assert rec["as_of"]["state_hash"] == blocks[2]["header"]["state_hash"]
    assert "not recomputed from the rule" in rec["as_of"]["state_hash_note"]
    assert rec["head"] == {"block_hash": blocks[4]["block_hash"],
                           "block_number": 4}
    verification = rec["verification"]
    assert verification["header_hash_recomputed_blocks"] == 5
    assert verification["body_verified_blocks"] == 3
    assert verification["suffix_header_only_blocks"] == 2
    assert verification["anchor_records_not_in_block"] == 1
    assert verification["parent_linkage_verified"] is True


def test_as_of_hash_matches_height(node_db):
    blocks = _seed_chain(node_db)
    by_height = active_rules_history.get_active_rules_as_of(block_number=3)
    by_hash = active_rules_history.get_active_rules_as_of(
        block_hash=blocks[3]["block_hash"])
    by_both = active_rules_history.get_active_rules_as_of(
        block_hash=blocks[3]["block_hash"], block_number=3)
    assert by_height == by_hash == by_both
    units = _by_rule(by_height)
    assert set(units) == {RULE_A, RULE_B, RULE_C, RULE_D}
    # Within the prefix, C is a displacement candidate for A.
    assert units[RULE_A]["effect"] == "present_effect_unknown"
    candidates = units[RULE_A]["displacement_candidates"]
    assert [c["candidate_unit_id"] for c in candidates] == [
        active_rules.unit_id(RULE_C)]
    assert candidates[0]["shared_outputs"] == ["o1"]
    # Rejected-only D: present, effect unknown, never inactive.
    assert units[RULE_D]["effect"] == "present_effect_unknown"
    assert units[RULE_D]["outcome_summary"] == {
        "accepted": 0, "rejected": 1, "unknown": 0}


def test_as_of_head_agrees_with_head_derivation(node_db):
    _seed_chain(node_db)
    rec = active_rules_history.get_active_rules_as_of(block_number=4)
    head = active_rules.get_active_rules()
    assert rec["status"] == head["status"] == "complete"
    assert _unit_ids(rec) == _unit_ids(head)
    assert {u["unit_id"]: u["effect"] for u in rec["units"]} == \
        {u["unit_id"]: u["effect"] for u in head["units"]}
    assert rec["coverage_root"] == head["coverage_root"]
    assert rec["anchor_root"] == head["anchor_root"]


def test_as_of_genesis(node_db):
    blocks = _seed_chain(node_db)
    rec = active_rules_history.get_active_rules_as_of(block_number=0)
    assert rec["status"] == "complete", rec
    assert rec["units"] == []
    assert rec["anchor_records"] == []
    assert rec["as_of"]["state_hash"] == blocks[0]["header"]["state_hash"]


def test_account_filter(node_db):
    _seed_chain(node_db)
    rec = active_rules_history.get_active_rules_as_of(
        block_number=4, account="acct0")
    assert {u["rule_text"] for u in rec["units"]} == {RULE_A, RULE_C}
    assert {r["account"] for r in rec["anchor_records"]} == {"acct0"}


def test_read_path_writes_zero_bytes(node_db):
    _seed_chain(node_db)
    before = hashlib.sha256(pathlib.Path(node_db).read_bytes()).hexdigest()
    for height in range(5):
        assert active_rules_history.get_active_rules_as_of(
            block_number=height)["status"] == "complete"
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_hash="f" * 64), "target_not_found")
    after = hashlib.sha256(pathlib.Path(node_db).read_bytes()).hexdigest()
    assert before == after


# --- target resolution refusals ---------------------------------------

def test_non_canonical_fork_target_refused(node_db):
    blocks = _seed_chain(node_db)
    fork = _block_data(3, blocks[2]["block_hash"],
                       [_tx("acct7", 0, "always o7[t] = i1[t].")])
    conn = sqlite3.connect(node_db)
    with conn:
        _insert(conn, fork)
    conn.close()
    rec = active_rules_history.get_active_rules_as_of(
        block_hash=fork["block_hash"])
    _assert_refusal(rec, "target_not_canonical")
    assert rec["as_of"]["state_hash"] is None
    # The canonical block at that height still answers.
    rec = active_rules_history.get_active_rules_as_of(block_number=3)
    assert rec["as_of"]["block_hash"] == blocks[3]["block_hash"]


def test_target_resolution_refusals(node_db):
    blocks = _seed_chain(node_db)
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_hash="f" * 64), "target_not_found")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_number=99), "target_not_canonical")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_hash=blocks[2]["block_hash"], block_number=3),
        "target_mismatch")
    _assert_refusal(active_rules_history.get_active_rules_as_of(),
                    "invalid_target")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_number=-1), "invalid_target")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_number=True), "invalid_target")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_hash="not-a-hash"), "invalid_target")
    _assert_refusal(active_rules_history.get_active_rules_as_of(
        block_number=2, deadline_ms=0), "deadline_exceeded")


# --- header / body / linkage forgery ----------------------------------

def test_forged_prefix_header_refused(node_db):
    blocks = _seed_chain(node_db)
    _tamper_block_data(
        node_db, blocks[1]["block_hash"],
        lambda d: d["header"].__setitem__(
            "timestamp", d["header"]["timestamp"] + 1))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "header_mismatch")
    assert rec["block_hash"] == blocks[1]["block_hash"]
    # Target header was never verified, so no state_hash is echoed.
    assert rec["as_of"]["state_hash"] is None


def test_forged_target_state_hash_refused(node_db):
    blocks = _seed_chain(node_db)
    _tamper_block_data(
        node_db, blocks[2]["block_hash"],
        lambda d: d["header"].__setitem__("state_hash", "e" * 64))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "header_mismatch")


def test_forged_suffix_header_refused_but_target_state_known(node_db):
    blocks = _seed_chain(node_db)
    _tamper_block_data(
        node_db, blocks[4]["block_hash"],
        lambda d: d["header"].__setitem__(
            "timestamp", d["header"]["timestamp"] + 1))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "header_mismatch")
    assert rec["block_hash"] == blocks[4]["block_hash"]
    # Ancestry is unproven, so zero units -- but the target header
    # itself verified before the suffix, so its state_hash is known.
    assert rec["as_of"]["state_hash"] == blocks[2]["header"]["state_hash"]


def test_forged_prefix_body_refused(node_db):
    blocks = _seed_chain(node_db)

    def mutate(data):
        data["transactions"][0]["operations"]["0"] = \
            "always o2[t] = i1[t] + 99."
    _tamper_block_data(node_db, blocks[2]["block_hash"], mutate)
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "body_mismatch")
    assert rec["as_of"]["state_hash"] == blocks[2]["header"]["state_hash"]


def test_duplicate_transaction_body_refused(node_db):
    conn = sqlite3.connect(node_db)
    with conn:
        genesis = _genesis_data()
        prev = _insert(conn, genesis)
        tx = _tx("acct0", 0, RULE_A)
        dup = _block_data(1, prev, [tx, dict(tx)])
        _insert(conn, dup)
        conn.execute(
            "INSERT OR REPLACE INTO chain_state (key, value)"
            " VALUES ('canonical_head_hash', ?)", (dup["block_hash"],))
    conn.close()
    rec = active_rules_history.get_active_rules_as_of(block_number=1)
    _assert_refusal(rec, "body_mismatch")


def test_forged_genesis_body_refused(node_db):
    blocks = _seed_chain(node_db)

    def mutate(data):
        tx = _tx("acct0", 0, RULE_A)
        data["transactions"] = [tx]
        data["tx_ids"] = [block_module.compute_tx_hash(tx)]
    _tamper_block_data(node_db, blocks[0]["block_hash"], mutate)
    rec = active_rules_history.get_active_rules_as_of(block_number=0)
    _assert_refusal(rec, "body_mismatch")


def test_column_linkage_tamper_refused(node_db):
    blocks = _seed_chain(node_db)
    _sql(node_db,
         "UPDATE blocks SET previous_hash=? WHERE block_hash=?",
         ("d" * 64, blocks[3]["block_hash"]))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "parent_linkage_mismatch")


# --- anchor verification ----------------------------------------------

def test_anchor_tamper_after_target_does_not_refuse(node_db):
    blocks = _seed_chain(node_db)
    _sql(node_db,
         "UPDATE rule_anchor_v2 SET reason='tampered'"
         " WHERE block_hash=?", (blocks[3]["block_hash"],))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    assert rec["status"] == "complete", rec
    assert len(rec["units"]) == 2
    # The same tamper inside the prefix refuses.
    rec = active_rules_history.get_active_rules_as_of(block_number=3)
    _assert_refusal(rec, "anchor_mismatch")


def test_anchor_root_tamper_refused(node_db):
    blocks = _seed_chain(node_db)
    _sql(node_db,
         "UPDATE rule_anchor_blocks_v2 SET anchor_root=?"
         " WHERE block_hash=?", ("a" * 64, blocks[2]["block_hash"]))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "anchor_mismatch")


def test_anchor_parent_tamper_refused(node_db):
    blocks = _seed_chain(node_db)
    _sql(node_db,
         "UPDATE rule_anchor_blocks_v2 SET parent_hash=?"
         " WHERE block_hash=?", (ZERO, blocks[2]["block_hash"]))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "anchor_mismatch")


def test_recomputed_anchor_record_disagreeing_with_body_refused(node_db):
    """Digest and root recomputed after altering unit_id: the unkeyed
    anchor checks pass, the header-committed body cross-check catches
    it."""
    blocks = _seed_chain(node_db)
    conn = sqlite3.connect(node_db)
    conn.row_factory = sqlite3.Row
    with conn:
        rec = dict(conn.execute(
            "SELECT * FROM rule_anchor_v2 WHERE block_hash=?",
            (blocks[1]["block_hash"],)).fetchone())
        rec["unit_id"] = active_rules.unit_id("always o8[t] = i1[t].")
        rec["record_digest"] = active_rules._record_digest(rec)
        conn.execute(
            "UPDATE rule_anchor_v2 SET unit_id=?, record_digest=?"
            " WHERE tx_hash=? AND block_hash=?",
            (rec["unit_id"], rec["record_digest"], rec["tx_hash"],
             rec["block_hash"]))
        root = active_rules._h(
            blocks[1]["header"]["previous_hash"], blocks[1]["block_hash"],
            rec["record_digest"])
        conn.execute(
            "UPDATE rule_anchor_blocks_v2 SET anchor_root=?"
            " WHERE block_hash=?", (root, blocks[1]["block_hash"]))
    conn.close()
    rec = active_rules_history.get_active_rules_as_of(block_number=1)
    _assert_refusal(rec, "anchor_mismatch")


def test_missing_anchor_serves_labelled_incomplete(node_db):
    blocks = _seed_chain(node_db)
    _sql(node_db, "DELETE FROM rule_anchor_v2 WHERE block_hash=?",
         (blocks[2]["block_hash"],))
    _sql(node_db, "DELETE FROM rule_anchor_blocks_v2 WHERE block_hash=?",
         (blocks[2]["block_hash"],))
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    assert rec["status"] == "anchor_incomplete", rec
    assert rec["missing_anchor_blocks"] == [blocks[2]["block_hash"]]
    units = _by_rule(rec)
    assert units[RULE_A]["effect"] == "present_accepted"
    assert units[RULE_B]["effect"] == "present_effect_unknown"
    assert units[RULE_B]["outcome_summary"]["unknown"] == 1


def test_legacy_chain_without_anchor(node_db):
    _seed_chain(node_db, anchor=False)
    rec = active_rules_history.get_active_rules_as_of(block_number=4)
    assert rec["status"] == "complete", rec
    assert rec["attribution"] == "none"
    assert rec["anchor_coverage"] == {
        "anchor_since_block": None, "pre_anchor_blocks": 4}
    assert len(rec["units"]) == 5
    assert all(u["effect"] == "present_effect_unknown"
               for u in rec["units"])


def test_lost_watermark_refused(node_db):
    _seed_chain(node_db)
    _sql(node_db,
         "DELETE FROM rule_anchor_meta_v2"
         " WHERE key='anchor_since_block'")
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    _assert_refusal(rec, "anchor_mismatch")


def test_suffix_body_tamper_does_not_refuse_prefix(node_db):
    blocks = _seed_chain(node_db)

    def mutate(data):
        data["transactions"][0]["operations"]["0"] = \
            "always o2[t] = i1[t] + 99."
    _tamper_block_data(node_db, blocks[4]["block_hash"], mutate)
    rec = active_rules_history.get_active_rules_as_of(block_number=2)
    assert rec["status"] == "complete", rec
    assert len(rec["units"]) == 2
    # At the head itself the same tamper is a body refusal.
    rec = active_rules_history.get_active_rules_as_of(block_number=4)
    _assert_refusal(rec, "body_mismatch")
