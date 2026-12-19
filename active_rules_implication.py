"""Bounty 02 stage-1: engine implication verdict + verified replay.

Two surfaces the synthesis view (active_rules.py) and the differential
witness (active_rules_witness.py) do not claim on their own:

1. Implication verdict. Presence and exact-text ownership do not settle
   whether what a rule asked still holds in the running spec. For each
   rule in a bounded slice this asks the engine itself whether
   ``(running_spec) -> (rule as sent)`` is valid, via the pinned
   bindings' ``tau.valid`` -- no new engine binding is needed for this
   question. The answer is a separate field, never merged into the
   presence label: ``implied: true | false | null`` with the engine's
   reason verbatim on null. Derived wallet wording is conservative:
   ``enforced: yes`` only on ``implied:true``; ``in_part`` on
   ``implied:false`` with a conjunct still owned or kept inside an
   alternative; ``unknown`` otherwise. No ``enforced:no`` is served
   from formula non-implication alone, because non-implication of the
   whole formula does not prove the rule has no step-level effect.

   Bounds, because the engine cannot be stopped once a question
   starts: at most 32 questions per answer, 5 s each, 10 s together.
   Each question runs in a throwaway subprocess, so a timeout disposes
   the worker instead of leaving a question running inside the node;
   a timed-out question is not retried on this node for 10 minutes.
   Verdicts cache by (sha256(running_spec), sha256(rule_text)).
   Past the bounds rules read ``implied:null`` labelled, never guessed.
   The rule text is never rewritten to obtain a verdict; the only
   transformation is stripping one trailing period from each side so
   the implication can be formed.

2. Verified replay. A journal slice is link-checked as a stream
   (tau_journal.verify_entries), replayed through a caller-supplied
   replay function, and every replayed entry must reproduce its
   committed semantic fingerprint; the final ``spec_revision`` must
   equal the commit record's. Rules-only replay (RESET/REVISION
   entries) is permitted only under those two checks, with full-entry
   replay as fallback; if full replay also diverges the answer is a
   labelled refusal with zero rows, never a half-verified spec.

Node-local evidence only: no consensus, wire, or engine changes.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import tau_journal

MAX_QUESTIONS = 32
PER_QUESTION_S = 5.0
TOTAL_S = 10.0
NO_RETRY_S = 600.0

# (spec_sha, rule_sha) -> monotonic time of last timeout on this node.
_timed_out: Dict[Tuple[str, str], float] = {}


def _sha(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _strip_period(text: str) -> str:
    text = (text or "").strip()
    return text[:-1].rstrip() if text.endswith(".") else text


def implication_question(running_spec: str, rule_text: str) -> str:
    """The exact question put to the engine. Neither side is rewritten
    beyond stripping one trailing period so the implication parses."""
    return "(%s) -> (%s)." % (_strip_period(running_spec),
                              _strip_period(rule_text))


_WORKER = r"""
import json, sys
question = sys.stdin.read()
try:
    import tau_native
    tau = tau_native.load_tau_module()
    if not hasattr(tau, "valid"):
        print(json.dumps({"implied": None,
                          "reason": "pinned bindings expose no tau.valid"}))
    else:
        res = tau.valid(question)
        value = res.value if res else None
        reason = ""
        if value is None:
            reason = "; ".join(
                str(e).strip() for e in res.report.errors if str(e).strip()
            ) or str(res.report).strip() or "engine gave no verdict"
        print(json.dumps({"implied": value, "reason": reason}))
except Exception as exc:
    print(json.dumps({"implied": None, "reason": "%s: %s"
                      % (type(exc).__name__, exc)}))
"""


def subprocess_valid(question: str, timeout_s: float) -> Tuple[Optional[bool], str]:
    """Ask tau.valid in a throwaway worker; timeout disposes it.

    Returns (True|False|None, reason). A timeout is (None, "timeout")
    and the worker process is killed -- the engine cannot be stopped
    in-process, so the question never runs inside the node.
    """
    env = dict(os.environ)
    cwd = os.path.dirname(os.path.abspath(__file__))
    env["PYTHONPATH"] = cwd + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _WORKER], input=question,
            capture_output=True, text=True, timeout=timeout_s,
            cwd=cwd, env=env)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return None, ("worker produced no verdict: %s"
                      % (proc.stderr.strip()[-500:] or "no output"))
    try:
        payload = json.loads(lines[-1])
    except ValueError:
        return None, "worker verdict unparseable: %s" % lines[-1][-500:]
    implied = payload.get("implied")
    if implied is not True and implied is not False:
        implied = None
    return implied, str(payload.get("reason") or "")


def _enforced(implied: Optional[bool], rule: Dict[str, Any]) -> str:
    if implied is True:
        return "yes"
    if implied is False and (rule.get("kept_inside")
                             or rule.get("exact_text_present")):
        return "in_part"
    # implied:false with nothing kept, and implied:null, are both
    # unknown -- never "no": formula non-implication alone does not
    # prove the rule has no step-level effect.
    return "unknown"


def implication_rows(running_spec: str, rules: Sequence[Dict[str, Any]], *,
                     valid_fn: Optional[Callable] = None,
                     max_questions: int = MAX_QUESTIONS,
                     per_question_s: float = PER_QUESTION_S,
                     total_s: float = TOTAL_S,
                     cache: Optional[Dict[Tuple[str, str], bool]] = None,
                     clock: Callable[[], float] = time.monotonic,
                     ) -> Dict[str, Any]:
    """Per-rule implication verdicts for one running spec.

    `rules` items: {"rule_id", "text", optional "kept_inside",
    "exact_text_present"}. `valid_fn(question, timeout_s)` returns
    (True|False|None, reason); default is the subprocess tau.valid
    worker. Questions are asked in the order given; rules past the
    question/total bounds, or inside a timeout no-retry window, read
    implied:null with the reason named.
    """
    if not isinstance(running_spec, str) or not running_spec.strip():
        return {"status": "unavailable",
                "detail": "no running spec to ask against", "rows": []}
    ask = valid_fn or subprocess_valid
    cache = {} if cache is None else cache
    spec_sha = _sha(running_spec)
    deadline = clock() + total_s
    asked = 0
    rows: List[Dict[str, Any]] = []
    for rule in rules:
        text = rule.get("text") if isinstance(rule, dict) else None
        row: Dict[str, Any] = {
            "rule_id": rule.get("rule_id") if isinstance(rule, dict) else None,
            "implied": None, "reason": "", "cached": False,
        }
        if not isinstance(text, str) or not text.strip():
            row["reason"] = "empty rule text"
        else:
            key = (spec_sha, _sha(text))
            if key in cache:
                row["implied"] = cache[key]
                row["cached"] = True
            elif asked >= max_questions:
                row["reason"] = ("not asked: %d-question bound for this "
                                 "answer" % max_questions)
            elif clock() >= deadline:
                row["reason"] = ("not asked: %.0fs total implication "
                                 "budget exhausted" % total_s)
            elif (key in _timed_out
                  and clock() - _timed_out[key] < NO_RETRY_S):
                row["reason"] = ("not retried: this question timed out "
                                 "on this node within 10 minutes")
            else:
                asked += 1
                remaining = max(0.0, deadline - clock())
                try:
                    implied, reason = ask(
                        implication_question(running_spec, text),
                        min(per_question_s, remaining))
                except Exception as exc:  # worker failure is not a verdict
                    implied, reason = None, "%s: %s" % (
                        type(exc).__name__, exc)
                if implied is not True and implied is not False:
                    implied = None
                row["implied"] = implied
                row["reason"] = "" if implied is not None else (
                    reason or "engine gave no verdict")
                if implied is not None:
                    cache[key] = implied
                elif row["reason"] == "timeout":
                    _timed_out[key] = clock()
        row["enforced"] = _enforced(row["implied"],
                                    rule if isinstance(rule, dict) else {})
        rows.append(row)
    return {
        "status": "complete",
        "running_spec_sha256": spec_sha,
        "questions_asked": asked,
        "rows": rows,
        "scope": ("implied is formula implication of the rule as sent; "
                  "enforced:no is never served from non-implication alone"),
    }


# --- verified replay ---------------------------------------------------------

def verify_journal_slice(entries: Sequence[Any], *,
                         remembered: Optional[Tuple[int, Optional[str]]] = None,
                         ) -> Dict[str, Any]:
    """Link-check a journal slice as a stream.

    `remembered` is (seq, link) of the last previously checked entry;
    it is re-read against the slice before reuse, and only entries
    after it are link-checked. A remembered point that no longer
    matches refuses -- the slice is rechecked from its start by the
    caller, never silently trusted.
    """
    entries = list(entries)
    start_prev, start_seq, checked_from = None, 0, 0
    if remembered is not None:
        seq, link = remembered
        match = [i for i, e in enumerate(entries)
                 if getattr(e, "seq", None) == seq]
        if not match or getattr(entries[match[0]], "link", None) != link:
            return {"status": "mismatch",
                    "detail": "remembered journal point no longer matches",
                    "rows": []}
        checked_from = match[0] + 1
        start_prev, start_seq = link, seq
    try:
        tau_journal.verify_entries(entries[checked_from:],
                                   start_prev=start_prev,
                                   start_seq=start_seq)
    except tau_journal.DivergenceError as exc:
        return {"status": "mismatch", "detail": str(exc), "rows": []}
    head = entries[-1] if entries else None
    return {"status": "complete", "detail": "",
            "entries": len(entries), "checked_from": checked_from,
            "head": (head.seq, head.link) if head is not None else None}


def _replay(entries: Sequence[Any], replay_fn: Callable,
            ) -> Tuple[Optional[int], Optional[str]]:
    """Replay entries; (final spec_revision, divergence detail)."""
    revision = None
    for entry in entries:
        observed = replay_fn(entry) or {}
        try:
            tau_journal.compare(entry.result_fingerprint,
                                observed.get("outputs"),
                                seq=entry.seq,
                                outcome=observed.get("outcome"))
        except tau_journal.DivergenceError as exc:
            return None, str(exc)
        if observed.get("spec_revision") is not None:
            revision = observed["spec_revision"]
    return revision, None


def verified_replay(entries: Sequence[Any], *,
                    expected_spec_revision: Optional[int],
                    replay_fn: Callable,
                    mode: str = "rules_only") -> Dict[str, Any]:
    """Replay a journal slice and verify it against the commit record.

    Link-check first; then replay (rules-only = RESET/REVISION
    entries when mode says so), requiring every entry to reproduce
    its committed semantic fingerprint and the final spec_revision to
    equal `expected_spec_revision`. Rules-only divergence falls back
    to full-entry replay once; full divergence is a labelled refusal
    with zero rows. `replay_fn(entry)` returns
    {"outputs", "outcome", "spec_revision"} as observed.
    """
    entries = list(entries)
    link = verify_journal_slice(entries)
    if link["status"] != "complete":
        return {**link, "mode_used": None, "spec_revision": None}

    def attempt(subset, label):
        revision, divergence = _replay(subset, replay_fn)
        if divergence is not None:
            return None, divergence
        if (expected_spec_revision is not None
                and revision != expected_spec_revision):
            return None, ("spec_revision mismatch: replayed %r, commit "
                          "record %r" % (revision, expected_spec_revision))
        return {"status": "complete", "detail": "", "mode_used": label,
                "spec_revision": revision, "entries": len(entries),
                "replayed": len(subset),
                "head": link["head"]}, None

    if mode == "rules_only":
        subset = [e for e in entries
                  if e.kind in (tau_journal.RESET, tau_journal.REVISION)]
        result, divergence = attempt(subset, "rules_only")
        if result is not None:
            return result
        result, full_divergence = attempt(entries, "full")
        if result is not None:
            result["fallback_reason"] = divergence
            return result
        return {"status": "mismatch",
                "detail": full_divergence or divergence,
                "rows": [], "mode_used": None, "spec_revision": None}
    result, divergence = attempt(entries, "full")
    if result is not None:
        return result
    return {"status": "mismatch", "detail": divergence, "rows": [],
            "mode_used": None, "spec_revision": None}
