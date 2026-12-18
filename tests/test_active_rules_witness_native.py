"""Differential witness on the REAL Tau engine.

Four policy parts with nested caps (1000/500/100/50): every part is
the binding cap on some probe band, so removing each part alone must
flip exactly its band and earn proven_effective on the native engine
-- not only the tightest part. Boundary probes (cap-1/cap/cap+1) are
included per part. A shadowed duplicate cap stays effect_unknown.
Run this file on its own (native stream typing is process-global).
"""
import pytest

import active_rules_witness as witness
from consensus.rule_offers import clause_body_v1
from test_rule_change_guard_native import _native_available, real  # noqa: F401

pytestmark = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")


def _cap(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) )." % limit)


def _parts(*limits):
    return [(i + 1, clause_body_v1(_cap(limit)))
            for i, limit in enumerate(limits)]


PROBES = [10, 49, 50, 51, 75, 99, 100, 101, 300, 499, 500, 501,
          750, 999, 1000, 1001, 1500]


def test_native_every_part_proven_effective(real):
    result = witness.differential_witness(
        _parts(1000, 500, 100, 50), PROBES)
    assert result["status"] == "complete"
    assert result["full_gate_blocked"] == [a > 50 for a in PROBES]
    by_part = {r["part"]: r for r in result["parts"]}
    assert by_part[4]["label"] == "proven_effective"
    assert by_part[4]["flip_probes"] == [51, 75, 99, 100]
    assert by_part[3]["label"] == "proven_effective_conditional"
    assert by_part[3]["conditional_flip_probes"] == [101, 300, 499, 500]
    assert by_part[3]["conditioned_on_removed"] == [4]
    assert by_part[2]["conditional_flip_probes"] == [501, 750, 999, 1000]
    assert by_part[1]["conditional_flip_probes"] == [1001, 1500]
    assert by_part[1]["conditioned_on_removed"] == [4, 3, 2]


def test_native_shadowed_duplicate_cap_effect_unknown(real):
    result = witness.differential_witness(_parts(100, 100), [50, 100, 150])
    assert result["full_gate_blocked"] == [False, False, True]
    assert [r["label"] for r in result["parts"]] == [
        "effect_unknown", "effect_unknown"]


def test_native_single_part_boundary(real):
    result = witness.differential_witness(_parts(50), [49, 50, 51])
    assert result["full_gate_blocked"] == [False, False, True]
    assert result["parts"][0]["label"] == "proven_effective"
    assert result["parts"][0]["flip_probes"] == [51]
