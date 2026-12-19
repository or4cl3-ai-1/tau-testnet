"""Implication verdict on the REAL Tau engine (tau.valid).

Displaced-but-implied, in-force-but-not-implied, and a semantic-error
question must read implied true/false/null+reason exactly, through the
subprocess worker (timeout disposes it). Run in CI's real-Tau job;
skipped where the native module is not built.
"""
import pytest

import active_rules_implication as impl
from test_rule_change_guard_native import _native_available

pytestmark = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")

CAP50 = ("always ( (i1[t]:bv[24] > { #x000032 }:bv[24]) ? "
         "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
         "(o5[t]:bv[24] = { #x000001 }:bv[24]) ).")
CAP100 = CAP50.replace("#x000032", "#x000064")


SPEC_EQ5 = "always (o31[t]:bv[24] = { 5 }:bv[24])."
RULE_GT3 = "always (o31[t]:bv[24] > { 3 }:bv[24])."


def test_native_displaced_but_implied():
    # Shared-spec domain: running spec pins o31=5, so the displaced
    # looser rule o31>3 as sent still holds on every trace.
    out = impl.implication_rows(
        SPEC_EQ5, [{"rule_id": "gt3", "text": RULE_GT3,
                    "kept_inside": ["eq5-unit"]}])
    row = out["rows"][0]
    assert row["implied"] is True and row["enforced"] == "yes"


def test_native_policy_clause_tighter_does_not_imply_looser():
    # A policy clause is an equality on both branches: at an amount
    # between the caps, cap50 demands o5=0 and cap100 demands o5=1.
    # Neither clause implies the other as a formula; part effect is
    # the differential witness's job, never implication's.
    for spec, rule in ((CAP50, CAP100), (CAP100, CAP50)):
        row = impl.implication_rows(
            spec, [{"rule_id": "cap", "text": rule}])["rows"][0]
        assert row["implied"] is False and row["enforced"] == "unknown"


def test_native_in_force_but_not_implied():
    # Running spec is the looser cap; the tighter rule does not hold.
    # With a conjunct kept inside, wording is in_part -- never "no".
    out = impl.implication_rows(
        CAP100, [{"rule_id": "cap50", "text": CAP50,
                  "kept_inside": ["cap100-unit"]}])
    row = out["rows"][0]
    assert row["implied"] is False and row["enforced"] == "in_part"
    bare = impl.implication_rows(
        CAP100, [{"rule_id": "cap50", "text": CAP50}])["rows"][0]
    assert bare["implied"] is False and bare["enforced"] == "unknown"


def test_native_semantic_error_null_with_reason():
    out = impl.implication_rows(
        CAP50, [{"rule_id": "bad",
                 "text": "always (o5[t]:bv[24] = i99[t]:bv[8])."}])
    row = out["rows"][0]
    assert row["implied"] is None and row["reason"]
    assert row["enforced"] == "unknown"
