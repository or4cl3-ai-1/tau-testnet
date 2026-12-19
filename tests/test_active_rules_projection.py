"""Bounty 02 stage-1: running-spec projection, implication RPC
glue, both-sides wallet wording, spec_text() gating call.

Mock path: spec text and engine verdicts are injected; the native
cells live in test_active_rules_projection_native.py.
"""
import active_rules_projection as proj
import tau_defs
from commands import checkruleeffect, getactiverules


def _unit(uid, text, accounts, effect="present_accepted"):
    return {"unit_id": uid, "rule_text": text, "accounts": accounts,
            "effect": effect, "occurrences": 1, "outputs": [],
            "outcome_summary": {"accepted": 1, "rejected": 0,
                                "unknown": 0},
            "displacement_candidates": []}


UNITS = [
    _unit("u1", "always o26[t] = {7}:bv[8].", ["acctA"]),
    _unit("u2", "always o27[t] = {3}:bv[8].", ["acctA", "acctB"]),
    _unit("u3", "always o28[t] = {9}:bv[8].", ["acctB"],
          effect="present_effect_unknown"),
]
SPEC = ("always o26[t] = {7}:bv[8] && always o27[t] = {3}:bv[8] && "
        "(always (i12 != acctB && o28[t] = {9}:bv[8]) || "
        "always (i12 != acctB || o28[t] = {1}:bv[8])) && "
        "always o29[t] = i1[t].")


def test_split_top_level_only():
    parts = proj.split_top_level_conjuncts(SPEC)
    assert len(parts) == 4
    assert "||" in parts[2]  # alternative stays one unit
    assert proj.split_top_level_conjuncts(
        "always (o1[t] = {1}:bv[8] && o2[t] = {2}:bv[8]).") == [
        "o1[t] = {1}:bv[8]", "o2[t] = {2}:bv[8]"]


def test_projection_exact_kept_inside_unmatched_mixed():
    out = proj.project(SPEC, UNITS)
    assert out["running_spec"]["available"] is True
    assert out["running_spec"]["text"] == SPEC  # verbatim
    origins = out["origins"]
    assert origins["u1"]["exact_text_present"] is True
    assert origins["u1"]["owner"] == "acctA"
    assert origins["u2"]["mixed"] is True
    assert origins["u2"]["owner"] is None
    assert origins["u2"]["owners"] == ["acctA", "acctB"]
    # Guarded alternative: origin not exact, kept inside, no owner
    # invented for the alternative.
    assert origins["u3"]["exact_text_present"] is False
    assert len(origins["u3"]["kept_inside"]) == 1
    alternative = [c for c in out["current_units"]
                   if c["current_unit_id"] in origins["u3"]["kept_inside"]]
    assert alternative[0]["conditional"] is True
    assert alternative[0]["owner"] is None
    assert alternative[0]["current_unit_id"] in out["unmatched"]
    # o29 conjunct matches no origin: unmatched, owner null.
    assert len(out["unmatched"]) == 2
    assert out["classification_complete"] is True


def test_projection_unavailable_exact_is_null_never_false():
    out = proj.project(None, UNITS)
    assert out["running_spec"]["available"] is False
    assert out["running_spec"]["state"] == "spec_text_unavailable"
    assert all(o["exact_text_present"] is None
               for o in out["origins"].values())
    assert out["classification_complete"] is False


def _record():
    return {"status": "complete", "head_hash": "h", "units": UNITS}


def test_enrich_implication_merges_verdicts_never_enforced_no():
    answers = iter([(True, ""), (False, ""), (False, "")])
    out = proj.enrich(
        _record(), account="acctA", implication=True,
        spec_provider=lambda: {"text": SPEC, "spec_revision": 7},
        valid_fn=lambda q, t: next(answers),
        clause_rows=[])
    by_id = {u["unit_id"]: u for u in out["units"]}
    assert by_id["u1"]["implied"] is True
    assert by_id["u1"]["enforced"] == "yes"
    assert by_id["u2"]["implied"] is False
    assert by_id["u2"]["enforced"] == "in_part"  # exact text present
    assert by_id["u3"]["implied"] is False
    assert by_id["u3"]["enforced"] == "in_part"  # kept inside
    assert all(u["enforced"] != "no" for u in out["units"])
    assert out["implication"]["questions_asked"] == 3


def test_enrich_implication_without_spec_is_null_labelled():
    out = proj.enrich(
        _record(), implication=True,
        spec_provider=lambda: {"text": None,
                               "state": "spec_text_unavailable",
                               "detail": "lent"})
    assert out["implication"]["status"] == "unavailable"
    assert all(u["implied"] is None and u["enforced"] == "unknown"
               for u in out["units"])
    assert "spec_text_unavailable" in out["units"][0]["implied_reason"]


def test_wallet_both_sides_wording():
    rows = [
        {"acceptor_pubkey": "acctA",
         "target_stream": tau_defs.policy_part_index(1),
         "clause_body": "i1 > 50 ? o5 = 0 : o5 = 1"},
        {"acceptor_pubkey": "acctA",
         "target_stream": tau_defs.policy_part_index(2),
         "clause_body": "i1 > 100 ? o5 = 0 : o5 = 1"},
        {"acceptor_pubkey": "acctB",
         "target_stream": tau_defs.policy_part_index(1),
         "clause_body": "o5 = 1"},
    ]
    out = proj.enrich(
        _record(), account="acctA",
        spec_provider=lambda: {"text": SPEC}, clause_rows=rows)
    wallet = out["wallet"]
    assert [p["part"] for p in wallet["as_sender"]["policy_parts"]] == [1, 2]
    assert "every part must allow" in wallet["as_sender"]["policy_wording"]
    sent = {r["unit_id"] for r in wallet["as_sender"]["rules_sent"]}
    assert sent == {"u1", "u2"}
    assert "sender's policy parts" in wallet["as_receiver"]["wording"]
    blob = str(wallet).lower()
    assert "inactive" not in blob.replace("never", "").replace(
        "no rule here is called inactive", "")
    assert "not enforced" not in blob.replace(
        "called inactive or not enforced", "")


def test_wallet_guarded_unit_named_for_account():
    spec = "always ((i12 = acctA) -> o26[t] = {7}:bv[8])."
    out = proj.enrich(_record(), account="acctA",
                      spec_provider=lambda: {"text": spec},
                      clause_rows=[])
    guarded = out["wallet"]["as_receiver"]["guarded_units"]
    assert len(guarded) == 1
    current = out["current_units"][0]
    assert current["account_guard"] == "acctA"
    assert current["conditional"] is True


def test_refusal_record_passes_through():
    record = {"status": "anchor_mismatch", "detail": "x"}
    assert proj.enrich(record, implication=True) is record


def test_spec_text_gating_call_surfaces():
    # Worker protocol + client + session layers all expose it; the
    # in-process session refuses (reads never borrow the live
    # evaluator).
    import tau_session
    import tau_speculation
    import tau_speculation_worker

    assert hasattr(tau_speculation_worker._Session, "spec_text")
    assert hasattr(tau_speculation.SpeculationSession, "spec_text")
    assert hasattr(tau_session.WorkerSession, "spec_text")
    in_process = tau_session.InProcessSession.__new__(
        tau_session.InProcessSession)
    result = tau_session.EvaluatorSession.spec_text(in_process)
    assert result["ok"] is False


def test_worker_spec_text_unavailable_without_binding():
    import tau_speculation_worker as worker

    session = worker._Session(tau_module=None, binding_id="test")
    result = session.spec_text()
    assert result["ok"] is False
    assert "current_spec" in result["error"]

    class _Itp:
        spec_revision = 3
        time_point = 9

        def current_spec(self):
            return "always o1[t] = i1[t]."

    session.itp = _Itp()
    result = session.spec_text()
    assert result == {"ok": True, "text": "always o1[t] = i1[t].",
                      "time_point": 9, "spec_revision": 3}


def test_command_parsing(monkeypatch):
    seen = {}

    def fake_get(account=None):
        seen["account"] = account
        return {"status": "complete", "units": []}

    def fake_enrich(record, **kwargs):
        seen.update(kwargs)
        return record

    import active_rules
    monkeypatch.setattr(active_rules, "get_active_rules", fake_get)
    monkeypatch.setattr(proj, "enrich", fake_enrich)

    resp = getactiverules.execute("getactiverules acctA implication", None)
    assert seen["account"] == "acctA" and seen["implication"] is True
    resp = checkruleeffect.execute("checkruleeffect acctB", None)
    assert seen["account"] == "acctB" and seen["implication"] is True
    resp = getactiverules.execute("getactiverules a b c", None)
    assert "INVALID_PARAMS" in str(resp)
