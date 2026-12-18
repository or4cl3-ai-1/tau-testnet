"""Differential witness + journal/anchor integrity cells (mock evaluator).

The native-engine cells live in test_active_rules_witness_native.py;
these pin the witness logic itself: removal flips are the only route
to proven_effective, engine refusals never upgrade, and every journal
/ anchor corruption class refuses with zero positive rows.
"""
import copy
import re
import sqlite3

import pytest

import active_rules
import active_rules_witness as witness
import config
import db
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from consensus.rule_offers import clause_body_v1


def _cap(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)


def _parts(*limits):
    return [(i + 1, clause_body_v1(_cap(limit)))
            for i, limit in enumerate(limits)]


@pytest.fixture()
def mock_pool():
    def decide(body, inputs):
        limit = int(re.search(r"#x([0-9a-f]{6})", body).group(1), 16)
        amount = int(inputs["i1"])
        return 0 if amount > limit else 1

    ev = MockPolicyEvaluator(decide=decide, pool="apply")
    sender_policy.set_evaluator("apply", ev)
    yield ev
    sender_policy.set_evaluator("apply", None)


PROBES = [10, 49, 50, 51, 75, 99, 100, 101, 300, 499, 500, 501,
          750, 999, 1000, 1001, 1500]


def test_every_part_proven_by_its_own_removal_flip(mock_pool):
    result = witness.differential_witness(
        _parts(1000, 500, 100, 50), PROBES)
    assert result["status"] == "complete"
    assert result["full_gate_blocked"] == [a > 50 for a in PROBES]
    by_part = {r["part"]: r for r in result["parts"]}
    # Only the tightest part flips unconditionally. Peeling it proves
    # each looser part conditional on the tighter removals, labelled
    # as conditional -- all four evidenced, none overclaimed.
    assert by_part[4]["label"] == "proven_effective"
    assert by_part[4]["flip_probes"] == [51, 75, 99, 100]
    assert by_part[3]["label"] == "proven_effective_conditional"
    assert by_part[3]["conditional_flip_probes"] == [101, 300, 499, 500]
    assert by_part[3]["conditioned_on_removed"] == [4]
    assert by_part[2]["conditional_flip_probes"] == [501, 750, 999, 1000]
    assert by_part[2]["conditioned_on_removed"] == [4, 3]
    assert by_part[1]["conditional_flip_probes"] == [1001, 1500]
    assert by_part[1]["conditioned_on_removed"] == [4, 3, 2]


def test_boundary_probes_cap_itself_allowed(mock_pool):
    result = witness.differential_witness(_parts(100), [99, 100, 101])
    assert result["full_gate_blocked"] == [False, False, True]
    assert result["parts"][0]["flip_probes"] == [101]
    assert result["parts"][0]["label"] == "proven_effective"


def test_shadowed_part_stays_effect_unknown_never_inactive(mock_pool):
    # Two identical caps: removing either alone flips nothing.
    result = witness.differential_witness(_parts(100, 100), [50, 150])
    assert [r["label"] for r in result["parts"]] == [
        "effect_unknown", "effect_unknown"]
    assert all(r["flip_probes"] == [] for r in result["parts"])


def test_build_refusal_is_unavailable_never_proven(mock_pool):
    parts = _parts(1000, 50)
    mock_pool.fail_build(parts[1][1])
    result = witness.differential_witness(parts, [10, 75, 1500])
    by_part = {r["part"]: r for r in result["parts"]}
    assert by_part[2]["label"] == "unavailable"
    assert by_part[2]["flip_probes"] == []
    # Probes the refusal touched are undecidable, named not hidden.
    assert 75 in by_part[2]["undecidable_probes"]


def test_step_refusal_is_unavailable_never_proven(mock_pool):
    parts = _parts(50)
    mock_pool.fail_step(parts[0][1])
    result = witness.differential_witness(parts, [10, 75])
    assert result["parts"][0]["label"] == "unavailable"
    assert result["full_gate_blocked"] == [None, None]


def test_witness_input_bounds_refuse_labelled(mock_pool):
    assert witness.differential_witness([], [1])["status"] == "unavailable"
    assert witness.differential_witness(
        _parts(1, 2, 3, 4) + [(5, "x")], [1])["status"] == "unavailable"
    dup = [(1, clause_body_v1(_cap(1))), (1, clause_body_v1(_cap(2)))]
    assert witness.differential_witness(dup, [1])["status"] == "unavailable"
    assert witness.differential_witness(
        _parts(100), [])["status"] == "unavailable"
    assert witness.differential_witness(
        _parts(100), list(range(65)))["status"] == "unavailable"
    assert witness.differential_witness(
        _parts(100), [-1])["status"] == "unavailable"
    assert witness.differential_witness(
        _parts(100), [True])["status"] == "unavailable"


# --- journal integrity -------------------------------------------------------

def _journal(n=5):
    entries, prev = [], witness.JOURNAL_GENESIS
    for i in range(n):
        entry = witness.make_journal_entry(
            i, prev, account=f"acct{i % 2}", part=1, cap=1000 - i * 100)
        entries.append(entry)
        prev = entry["entry_hash"]
    return entries


def test_journal_verifies_and_rebuild_is_identical():
    entries = _journal()
    first = witness.verify_journal(entries)
    second = witness.verify_journal(copy.deepcopy(entries))
    assert first["status"] == "complete"
    assert first["entries"] == 5
    assert first["head_hash"] == entries[-1]["entry_hash"]
    assert first == second


@pytest.mark.parametrize("mutate,status", [
    (lambda e: e.pop(2), "incomplete"),                # gap
    (lambda e: e.insert(2, dict(e[1])), "incomplete"),  # duplicate seq
    (lambda e: e[2].update(cap=1), "incomplete"),       # corrupt hash
    (lambda e: e[3].update(prev_hash="f" * 64), "incomplete"),  # broken link
    (lambda e: e.__setitem__(2, "not-an-entry"), "unavailable"),
    (lambda e: e[2].pop("entry_hash"), "unavailable"),
    (lambda e: e[2].update(seq="2"), "unavailable"),
])
def test_journal_corruption_refuses_zero_rows(mutate, status):
    entries = _journal()
    mutate(entries)
    result = witness.verify_journal(entries)
    assert result["status"] == status
    assert result["rows"] == []
    assert result["head_hash"] is None


def test_journal_payload_tamper_after_hash_refused():
    entries = _journal()
    entries[4]["account"] = "attacker"
    assert witness.verify_journal(entries)["status"] == "incomplete"


# --- anchor table integrity --------------------------------------------------

@pytest.fixture()
def anchored_db(tmp_path, monkeypatch):
    path = str(tmp_path / "node.db")
    monkeypatch.setattr(config, "STRING_DB_PATH", path)
    db._db_conn = None
    db.init_db()
    active_rules.reset_cache()
    prev = "0" * 64
    for i in range(3):
        block_hash = f"{i + 1:064x}"
        active_rules.record_outcomes(block_hash, i, prev, [{
            "tx_hash": f"tx{i}", "account": "acct", "sequence": i,
            "unit_id": active_rules.unit_id(f"always o{i + 1}[t] = i1[t]."),
            "outcome": "accepted", "reason": None}])
        prev = block_hash
    yield path
    db._db_conn = None
    active_rules.reset_cache()


def _sql(path, statement, args=()):
    conn = sqlite3.connect(path)
    with conn:
        conn.execute(statement, args)
    conn.close()


def test_anchor_tables_verify_clean(anchored_db):
    result = witness.verify_anchor_tables()
    assert result["status"] == "complete"
    assert result["blocks"] == 3 and result["records"] == 3
    assert len(result["rows"]) == 3


@pytest.mark.parametrize("statement", [
    "UPDATE rule_anchor_v2 SET outcome='rejected' WHERE tx_hash='tx1'",
    "UPDATE rule_anchor_v2 SET reason='forged' WHERE tx_hash='tx1'",
    "UPDATE rule_anchor_blocks_v2 SET anchor_root='" + "a" * 64 + "'"
    " WHERE block_number=1",
    "UPDATE rule_anchor_blocks_v2 SET parent_hash='" + "b" * 64 + "'"
    " WHERE block_number=1",
    "DELETE FROM rule_anchor_meta_v2 WHERE key='anchor_since_block'",
    "DELETE FROM rule_anchor_blocks_v2 WHERE block_number=1",
])
def test_anchor_tamper_refuses_zero_rows(anchored_db, statement):
    _sql(anchored_db, statement)
    result = witness.verify_anchor_tables()
    assert result["status"] == "anchor_mismatch"
    assert result["rows"] == []
