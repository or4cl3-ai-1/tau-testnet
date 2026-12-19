"""Running-spec projection on the REAL Tau engine.

A worker session is built at a baseline spec, a rule revision is
applied through i0, and spec_text() must return the engine's own
current spec -- which the projection then reads for exact presence.
Skipped where the native module is not built; run in CI's real-Tau
job (needs the file added to the workflow's native list).
"""
import pytest

import active_rules_projection as proj
from test_rule_change_guard_native import _native_available

pytestmark = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")

BASELINE = "always (o0[t] = i0[t])."
RULE = "always (o31[t]:bv[24] = { 5 }:bv[24])."


def test_native_spec_text_projection():
    import tau_session

    session = tau_session.WorkerSession.spawn(BASELINE)
    try:
        session.apply_rule(RULE)
        result = session.spec_text()
    finally:
        session.dispose()
    assert result["ok"] is True, result
    assert result["text"].strip()
    out = proj.project(result["text"], [{
        "unit_id": "u1", "rule_text": RULE, "accounts": ["acctA"],
        "effect": "present_accepted"}])
    # The engine may print the rule in its own normal form; exact
    # presence is syntactic, so either it matches verbatim or it is
    # honestly false with the engine text served -- never null once
    # a spec was read, and never a guessed owner.
    assert out["running_spec"]["available"] is True
    assert out["origins"]["u1"]["exact_text_present"] in (True, False)
    assert out["current_units"]
