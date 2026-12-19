"""Implication verdict + verified replay cells (mock engine).

The engine question is injected, so these cells pin the labelling,
bounds, cache, no-retry, and replay-verification semantics without
the native module. Native cells live in
test_active_rules_implication_native.py and run in CI's real-Tau job.
"""
from dataclasses import replace

import active_rules_implication as impl
import tau_journal

SPEC = "always (o5[t]:bv[24] = { #x000001 }:bv[24])."


def _rule(rule_id, text="always (o5[t]:bv[24] = { #x000001 }:bv[24]).",
          **kw):
    return {"rule_id": rule_id, "text": text, **kw}


def test_implied_true_enforced_yes_question_shape():
    seen = []

    def ask(question, timeout):
        seen.append((question, timeout))
        return True, ""

    out = impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask)
    assert out["status"] == "complete" and out["questions_asked"] == 1
    row = out["rows"][0]
    assert row["implied"] is True and row["enforced"] == "yes"
    assert seen[0][0] == ("(always (o5[t]:bv[24] = { #x000001 }:bv[24]))"
                          " -> (always (o5[t]:bv[24] = { #x000001 }:bv[24])).")
    assert seen[0][1] == impl.PER_QUESTION_S


def test_implied_false_never_enforced_no():
    ask = lambda q, t: (False, "")
    kept = impl.implication_rows(
        SPEC, [_rule("a", kept_inside=["u1"])], valid_fn=ask)["rows"][0]
    assert kept["implied"] is False and kept["enforced"] == "in_part"
    exact = impl.implication_rows(
        SPEC, [_rule("a", exact_text_present=True)],
        valid_fn=ask)["rows"][0]
    assert exact["enforced"] == "in_part"
    bare = impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask)["rows"][0]
    assert bare["implied"] is False and bare["enforced"] == "unknown"


def test_null_reason_verbatim_and_worker_failure():
    out = impl.implication_rows(
        SPEC, [_rule("a")],
        valid_fn=lambda q, t: (None, "solver_error: UNKNOWN"))
    row = out["rows"][0]
    assert row["implied"] is None
    assert row["reason"] == "solver_error: UNKNOWN"
    assert row["enforced"] == "unknown"

    def boom(q, t):
        raise RuntimeError("worker lost")

    row = impl.implication_rows(SPEC, [_rule("b")],
                                valid_fn=boom)["rows"][0]
    assert row["implied"] is None and "worker lost" in row["reason"]


def test_question_bound_and_total_budget():
    calls = []
    ask = lambda q, t: calls.append(q) or (True, "")
    rules = [_rule(str(i), text="always (o5[t] = %d)." % i)
             for i in range(40)]
    out = impl.implication_rows(SPEC, rules, valid_fn=ask)
    assert out["questions_asked"] == impl.MAX_QUESTIONS == 32
    assert len(calls) == 32
    assert out["rows"][32]["implied"] is None
    assert "32-question bound" in out["rows"][32]["reason"]

    ticks = iter([0.0, 0.0, 11.0, 11.0])
    out = impl.implication_rows(
        SPEC, [_rule("a"), _rule("b", text="always (o5[t] = 2).")],
        valid_fn=lambda q, t: (True, ""), clock=lambda: next(ticks))
    assert out["rows"][1]["implied"] is None
    assert "budget exhausted" in out["rows"][1]["reason"]


def test_cache_by_spec_and_rule_sha():
    cache = {}
    calls = []
    ask = lambda q, t: calls.append(q) or (False, "")
    impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask, cache=cache)
    out = impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask,
                                cache=cache)
    assert len(calls) == 1 and out["questions_asked"] == 0
    assert out["rows"][0]["cached"] is True
    assert out["rows"][0]["implied"] is False
    # A different running spec is a different question.
    impl.implication_rows(SPEC + " ", [_rule("a")], valid_fn=ask,
                          cache=cache)
    assert len(calls) == 2


def test_timeout_no_retry_window():
    impl._timed_out.clear()
    calls = []
    ask = lambda q, t: calls.append(q) or (None, "timeout")
    now = [1000.0]
    clock = lambda: now[0]
    out = impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask,
                                clock=clock)
    assert out["rows"][0]["reason"] == "timeout"
    now[0] += 60.0
    out = impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask,
                                clock=clock)
    assert len(calls) == 1 and out["questions_asked"] == 0
    assert "not retried" in out["rows"][0]["reason"]
    now[0] += impl.NO_RETRY_S
    impl.implication_rows(SPEC, [_rule("a")], valid_fn=ask, clock=clock)
    assert len(calls) == 2
    impl._timed_out.clear()


def test_empty_spec_and_empty_rule_refuse_labelled():
    out = impl.implication_rows("", [_rule("a")],
                                valid_fn=lambda q, t: (True, ""))
    assert out["status"] == "unavailable" and out["rows"] == []
    row = impl.implication_rows(SPEC, [_rule("a", text="  ")],
                                valid_fn=lambda q, t: (True, ""))["rows"][0]
    assert row["implied"] is None and row["reason"] == "empty rule text"


# --- verified replay ---------------------------------------------------------

def _journal():
    journal = tau_journal.Journal()
    journal.record(tau_journal.RESET, phase=tau_journal.PHASE_APPLY,
                   units=(("always (o5[t] = 1).", True),),
                   result={"o5": "1"}, outcome="accepted")
    journal.record(tau_journal.STEP, phase=tau_journal.PHASE_APPLY,
                   inputs={"i1": "7"}, result={"o5": "1"})
    journal.record(tau_journal.REVISION, phase=tau_journal.PHASE_APPLY,
                   rule_text="always (o5[t] = 2).",
                   result={"o5": "2"}, outcome="accepted")
    return journal.entries()


def _faithful(entry):
    outputs = {"o5": "2"} if entry.seq == 3 else {"o5": "1"}
    return {"outputs": outputs,
            "outcome": entry.outcome,
            "spec_revision": 5 if entry.seq == 3 else 4}


def test_verified_replay_rules_only():
    out = impl.verified_replay(_journal(), expected_spec_revision=5,
                               replay_fn=_faithful)
    assert out["status"] == "complete" and out["mode_used"] == "rules_only"
    assert out["replayed"] == 2 and out["spec_revision"] == 5


def test_verified_replay_fingerprint_divergence_refuses():
    def lying(entry):
        observed = _faithful(entry)
        if entry.seq == 3:
            observed["outputs"] = {"o5": "9"}
        return observed

    out = impl.verified_replay(_journal(), expected_spec_revision=5,
                               replay_fn=lying)
    assert out["status"] == "mismatch" and out["rows"] == []
    assert "diverged at entry 3" in out["detail"]


def test_verified_replay_spec_revision_mismatch_refuses():
    out = impl.verified_replay(_journal(), expected_spec_revision=6,
                               replay_fn=_faithful)
    assert out["status"] == "mismatch"
    assert "spec_revision mismatch" in out["detail"]


def test_verified_replay_rules_only_fallback_to_full():
    # Rules-only replay cannot reproduce the final revision here (the
    # STEP entry carries it), so full replay is the fallback and the
    # reason is named.
    def step_carries_revision(entry):
        observed = _faithful(entry)
        observed["spec_revision"] = 5 if entry.seq == 2 else (
            None if entry.seq == 3 else 4)
        return observed

    out = impl.verified_replay(_journal(), expected_spec_revision=5,
                               replay_fn=step_carries_revision)
    assert out["status"] == "complete" and out["mode_used"] == "full"
    assert "spec_revision mismatch" in out["fallback_reason"]


def test_verified_replay_broken_link_refuses_before_replay():
    entries = _journal()
    entries[1] = replace(entries[1], inputs={"i1": "8"})
    called = []
    out = impl.verified_replay(
        entries, expected_spec_revision=5,
        replay_fn=lambda e: called.append(e) or _faithful(e))
    assert out["status"] == "mismatch" and called == []
    assert "altered" in out["detail"]


def test_verify_journal_slice_remembered_point():
    entries = _journal()
    first = impl.verify_journal_slice(entries)
    assert first["status"] == "complete"
    again = impl.verify_journal_slice(entries, remembered=first["head"])
    assert again["status"] == "complete"
    assert again["checked_from"] == len(entries)
    stale = impl.verify_journal_slice(entries, remembered=(2, "0" * 16))
    assert stale["status"] == "mismatch" and stale["rows"] == []
