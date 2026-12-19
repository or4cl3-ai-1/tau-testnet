"""Bounty 02 stage-1: running-spec projection + implication RPC glue.

Closes the three surfaces the synthesis view (active_rules.py) listed
as specified-not-built:

1. Running-spec projection. The engine's own current spec text, read
   through the one gating worker call ``spec_text()``
   (tau_speculation_worker op ``spec_text`` ->
   ``interpreter.current_spec()``) on the authoritative worker
   session -- never the live in-process evaluator, never stored
   application text. Top-level conjuncts of that text are the
   current units; each origin unit from the derive gets
   ``exact_text_present`` (true/false, or null when no running spec
   could be read -- unknown, never folded into false), ``kept_inside``
   naming every current unit that contains it without equalling it
   (guarded alternatives), and exact-text ownership (identical text
   from two senders is one unit, owners both, owner null, mixed).
   A current unit matching no origin is ``owner: null`` and listed
   in ``unmatched`` -- no branch owner is invented.

2. Implication RPC integration. Opt-in per answer (bounded engine
   questions): per origin unit, ``(running_spec) -> (rule as sent)``
   via active_rules_implication, merged as separate fields
   ``implied``/``enforced``. ``enforced: "no"`` is never served from
   formula non-implication alone.

3. Both-sides wallet wording. For one account: the sender side
   (its registered policy parts, every part must allow, plus rules
   it sent) and the receiver side (current units guarded on this
   account, plus the standing fact that a sender's parts judge the
   payment). Wording is conservative: it says what landed, what the
   engine runs, and what is proven -- never "inactive", never
   "not enforced" without a step-level witness.

Node-local read surface only: no consensus, wire, or engine changes.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

import active_rules_implication

_GUARD_RE = re.compile(r"\bi12\s*=\s*(\{[^}]+\}[^\s)]*|[A-Za-z0-9_]+)")


def _sha(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def normalize(text: str) -> str:
    """Whitespace-normalized form for syntactic matching only. The
    served running_spec text itself is never normalized."""
    text = " ".join((text or "").split())
    if text.endswith("."):
        text = text[:-1].rstrip()
    return text


def split_top_level_conjuncts(text: str) -> List[str]:
    """Split a spec into top-level ``&&`` conjuncts.

    Depth counts (), [] and {}; ``&&`` inside any of them (guarded
    alternatives, quantifier bodies, bv literals) does not split.
    A leading ``always`` wrapper around the whole text is unwrapped
    one level when it parenthesizes everything.
    """
    body = normalize(text)
    if body.startswith("always (") and body.endswith(")"):
        inner = body[len("always ("):-1]
        if _balanced(inner):
            body = inner.strip()
    parts, depth, start, i = [], 0, 0, 0
    while i < len(body):
        ch = body[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and body.startswith("&&", i):
            parts.append(body[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    parts.append(body[start:].strip())
    return [p for p in parts if p]


def _balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _classify(unit_text: str) -> Dict[str, Any]:
    """Conditional/guard shape of one current unit. A guard is text,
    not a signer: account_guard only for an ``i12 = ACCOUNT`` guard
    on an implication antecedent."""
    conditional = "||" in unit_text or "->" in unit_text
    condition = None
    account_guard = None
    if "->" in unit_text and "||" not in unit_text:
        condition = unit_text.split("->", 1)[0].strip().strip("()").strip()
        match = _GUARD_RE.search(condition)
        if match:
            account_guard = match.group(1)
    return {"conditional": conditional, "condition": condition,
            "account_guard": account_guard}


def project(spec_text: Optional[str], units: Sequence[Dict[str, Any]], *,
            spec_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Project origin units onto the running spec.

    `units` are derive rows (unit_id, rule_text, accounts, effect).
    Returns running_spec / current_units / unmatched plus per-origin
    exact_text_present / kept_inside / owners / owner / mixed, keyed
    by unit_id under ``origins``. With no spec text, exact presence
    is null for every origin and classification is incomplete.
    """
    origins: Dict[str, Dict[str, Any]] = {}
    for unit in units:
        owners = sorted(unit.get("accounts") or [])
        origins[unit["unit_id"]] = {
            "exact_text_present": None,
            "kept_inside": [],
            "owners": owners,
            "owner": owners[0] if len(owners) == 1 else None,
            "mixed": len(owners) > 1,
        }
    if not isinstance(spec_text, str) or not spec_text.strip():
        meta = dict(spec_meta or {})
        return {
            "running_spec": {
                "available": False,
                "state": meta.pop("state", "spec_text_unavailable"),
                "detail": meta.pop(
                    "detail",
                    "no running spec could be read from the "
                    "authoritative worker; stored text is never "
                    "served as engine output"),
                **meta,
            },
            "current_units": [],
            "unmatched": [],
            "origins": origins,
            "classification_complete": False,
        }

    origin_by_norm: Dict[str, List[Dict[str, Any]]] = {}
    for unit in units:
        origin_by_norm.setdefault(normalize(unit.get("rule_text") or ""),
                                  []).append(unit)

    current_units, unmatched = [], []
    for conjunct in split_top_level_conjuncts(spec_text):
        norm = normalize(conjunct)
        matched = origin_by_norm.get(norm, [])
        owners = sorted({a for u in matched
                         for a in (u.get("accounts") or [])})
        row = {
            "current_unit_id": _sha(norm),
            "text": conjunct,
            **_classify(norm),
            "matched_origin_ids": [u["unit_id"] for u in matched],
            "owners": owners,
            "owner": owners[0] if len(owners) == 1 else None,
            "mixed": len(owners) > 1,
        }
        current_units.append(row)
        if not matched:
            unmatched.append(row["current_unit_id"])
        for unit in matched:
            origins[unit["unit_id"]]["exact_text_present"] = True

    # kept_inside: every current unit containing the origin text
    # without equalling it (guarded alternative). Containment is on
    # normalized text; it names scope, never ownership of a branch.
    for unit in units:
        origin = origins[unit["unit_id"]]
        if origin["exact_text_present"] is None:
            origin["exact_text_present"] = False
        norm = normalize(unit.get("rule_text") or "")
        # Origin may itself be a conjunction; its conjuncts are the
        # pieces an alternative can keep.
        def _core(piece):
            piece = normalize(piece)
            return piece[len("always "):].strip("()").strip() \
                if piece.startswith("always ") else piece
        pieces = [_core(p) for p in split_top_level_conjuncts(norm)]
        for row in current_units:
            current_norm = normalize(row["text"])
            if current_norm == norm:
                continue
            if (norm and norm in current_norm) or (
                    pieces and all(p and p in current_norm
                                   for p in pieces)):
                origin["kept_inside"].append(row["current_unit_id"])

    meta = dict(spec_meta or {})
    return {
        "running_spec": {
            "available": True,
            "text": spec_text,
            "sha256": _sha(spec_text),
            **meta,
        },
        "current_units": current_units,
        "unmatched": unmatched,
        "origins": origins,
        "classification_complete": True,
    }


# --- spec source -------------------------------------------------------------

def owner_spec_text() -> Dict[str, Any]:
    """Read spec_text() from the authoritative worker session.

    Returns {"text", "spec_revision", ...} or {"text": None, "state",
    "detail"}. The live in-process evaluator is never read: when the
    owner is not ACTIVE (lent to a proposal, unavailable, or not
    worker-backed) the projection is labelled unavailable and
    presence/provenance are still served by the derive.
    """
    try:
        import tau_authority
        owner = tau_authority.owner()
        if not owner.enabled:
            return {"text": None, "state": "spec_text_unavailable",
                    "detail": "authority is not worker-backed on this node"}
        session = owner.current()  # raises unless ACTIVE
    except Exception as exc:
        return {"text": None, "state": "spec_text_unavailable",
                "detail": f"authoritative worker not serving: {exc}"}
    try:
        result = session.spec_text()
    except Exception as exc:
        return {"text": None, "state": "spec_text_unavailable",
                "detail": f"spec_text() failed: {exc}"}
    if not isinstance(result, dict) or not result.get("ok"):
        detail = (result or {}).get("error") or "worker gave no spec text"
        return {"text": None, "state": "spec_text_unavailable",
                "detail": str(detail)}
    out = {"text": result.get("text"),
           "spec_revision": result.get("spec_revision"),
           "source": "authoritative_worker_spec_text"}
    out.update(_verify_tier1(owner, result))
    return out


def _verify_tier1(owner, result: Dict[str, Any]) -> Dict[str, Any]:
    """Tier-1 check: the worker's descriptor against the latest
    commit record. Every field present and equal, or verified is
    false naming the field -- never stored text as proof."""
    fields = {}
    try:
        import db
        commit = db.latest_block_commit() or {}
    except Exception:
        commit = {}
    descriptor = getattr(owner, "descriptor", None)
    checks = {
        "journal_head": (getattr(descriptor, "journal_head_hash", None),
                         commit.get("journal_head")),
        "spec_revision": (result.get("spec_revision"),
                          commit.get("spec_revision")),
    }
    try:
        import tau_reconstruction
        checks["native_build_id"] = (
            getattr(descriptor, "native_build_id", None),
            tau_reconstruction.native_build_id())
    except Exception:
        pass
    for name, (served, recorded) in checks.items():
        fields[name] = {"served": served, "recorded": recorded,
                        "equal": served is not None
                        and recorded is not None and served == recorded}
    bad = [n for n, f in fields.items() if not f["equal"]]
    return {
        "verified": not bad,
        "verify_tier": 1 if not bad else None,
        "owner_crosscheck": "checked",
        "verify_reason": ("" if not bad else
                          "tier-1 fields not all present and equal: "
                          + ", ".join(sorted(bad))),
        "verify_fields": fields,
    }


# --- both-sides wallet wording ----------------------------------------------

def _wording(unit: Dict[str, Any]) -> str:
    enforced = unit.get("enforced")
    if enforced == "yes":
        return ("The engine's running spec implies this rule as sent; "
                "it is enforced as written.")
    if enforced == "in_part":
        return ("Part of what this rule asked still holds in the "
                "running spec; the whole rule as sent is not implied. "
                "Whether the rest still binds is unproven.")
    if unit.get("exact_text_present") is True:
        return ("This rule's exact text is in the engine's running "
                "spec. Presence alone does not prove it changes "
                "every payment.")
    if unit.get("kept_inside"):
        return ("This rule's scope is kept inside a guarded "
                "alternative the engine runs; which branch binds a "
                "given payment is unproven.")
    if unit.get("exact_text_present") is None:
        return ("This rule landed and was accepted; the running "
                "spec could not be read, so its present scope is "
                "unknown -- not absent.")
    return ("This rule landed and was accepted; its exact text is "
            "not a top-level part of the running spec, and whether "
            "it still binds is unproven.")


def wallet_view(account: str, units: Sequence[Dict[str, Any]],
                current_units: Sequence[Dict[str, Any]], *,
                clause_rows: Optional[Sequence[Dict[str, Any]]] = None,
                ) -> Dict[str, Any]:
    """Both sides of a payment for one account, in wallet wording."""
    import tau_defs

    parts = []
    for row in clause_rows or []:
        if str(row.get("acceptor_pubkey")) != account:
            continue
        part = tau_defs.policy_part(int(row["target_stream"]))
        if part is not None:
            parts.append({"part": part, "body": row.get("clause_body")})
    parts.sort(key=lambda p: p["part"])

    sent = [{
        "unit_id": u["unit_id"], "effect": u.get("effect"),
        "exact_text_present": u.get("exact_text_present"),
        "implied": u.get("implied"), "enforced": u.get("enforced"),
        "wording": _wording(u),
    } for u in units if account in (u.get("accounts") or [])]

    guarded = [{
        "current_unit_id": c["current_unit_id"], "text": c["text"],
        "wording": ("A rule in the running spec is guarded on this "
                    "account; it constrains payments where this "
                    "account is the sender named in the guard."),
    } for c in current_units if c.get("account_guard") == account]

    return {
        "account": account,
        "as_sender": {
            "policy_parts": parts,
            "policy_wording": (
                f"{len(parts)} registered policy part(s); every part "
                "must allow a payment for it to proceed."
                if parts else
                "No registered policy parts; no sender policy of "
                "yours judges your payments."),
            "rules_sent": sent,
        },
        "as_receiver": {
            "guarded_units": guarded,
            "wording": ("Payments to you are judged by the sender's "
                        "policy parts, not yours. Rules guarded on "
                        "your account are listed; a rule's absence "
                        "here does not prove no rule constrains a "
                        "payment to you."),
        },
        "never_said": ("No rule here is called inactive or not "
                       "enforced: that word requires a step-level "
                       "witness, not absence or non-implication."),
    }


# --- RPC glue ----------------------------------------------------------------

def enrich(record: Dict[str, Any], *, account: Optional[str] = None,
           implication: bool = False,
           spec_provider: Callable[[], Dict[str, Any]] = owner_spec_text,
           valid_fn: Optional[Callable] = None,
           clause_rows: Optional[Sequence[Dict[str, Any]]] = None,
           ) -> Dict[str, Any]:
    """Add projection (+ optional implication, + wallet) to a derive
    record. Refusals pass through untouched."""
    if record.get("status") not in ("complete", "anchor_incomplete"):
        return record
    started = time.monotonic()
    spec = spec_provider() or {}
    spec_text = spec.pop("text", None)
    projection = project(spec_text, record.get("units") or [],
                         spec_meta=spec)
    out = dict(record)
    out["running_spec"] = projection["running_spec"]
    out["current_units"] = projection["current_units"]
    out["unmatched_current_units"] = projection["unmatched"]
    out["classification_complete"] = projection["classification_complete"]
    units = []
    for unit in record.get("units") or []:
        merged = dict(unit)
        merged.update(projection["origins"].get(unit["unit_id"], {}))
        units.append(merged)
    out["units"] = units

    if implication:
        if spec_text:
            verdict = active_rules_implication.implication_rows(
                spec_text,
                [{"rule_id": u["unit_id"], "text": u.get("rule_text"),
                  "kept_inside": u.get("kept_inside"),
                  "exact_text_present": u.get("exact_text_present")}
                 for u in units],
                valid_fn=valid_fn)
            by_id = {r["rule_id"]: r for r in verdict["rows"]}
            for unit in units:
                row = by_id.get(unit["unit_id"], {})
                unit["implied"] = row.get("implied")
                unit["implied_reason"] = row.get("reason", "")
                unit["enforced"] = row.get("enforced", "unknown")
            out["implication"] = {
                k: verdict[k] for k in
                ("status", "running_spec_sha256", "questions_asked",
                 "scope") if k in verdict}
        else:
            for unit in units:
                unit["implied"] = None
                unit["implied_reason"] = (
                    "spec_text_unavailable: no running spec to ask "
                    "against")
                unit["enforced"] = "unknown"
            out["implication"] = {"status": "unavailable",
                                  "questions_asked": 0}

    if account:
        if clause_rows is None:
            try:
                import db
                clause_rows = db.load_rule_clauses() or []
            except Exception:
                clause_rows = []
        out["wallet"] = wallet_view(account, units,
                                    projection["current_units"],
                                    clause_rows=clause_rows)
    out["projection_ms"] = round((time.monotonic() - started) * 1000, 3)
    return out
