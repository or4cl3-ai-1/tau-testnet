"""Clear view of active rules (Bounty 02 synthesis).

Usage: getactiverules [account_pubkey] [implication]
       checkruleeffect [account_pubkey]

Presence/coverage derived read-only from the canonical chain, cached
per head; attribution/outcomes from the minimal apply-time anchor.
The running-spec projection (engine text via the worker spec_text()
call, exact_text_present / kept_inside / ownership, both-sides
wallet wording for an account) is always included; when no running
spec can be read it is labelled unavailable and exact presence is
null, never false. `implication` (always on for checkruleeffect)
adds the bounded per-rule engine implication verdict. Effect labels
are three-valued; there is no inactive value and no enforced:no
from non-implication alone. Refusals are labelled, never partial.
"""
import api_response

_USAGE = "Usage: getactiverules [account_pubkey] [implication]"


def execute(raw_command: str, container, *, force_implication: bool = False):
    parts = raw_command.split()
    name = parts[0] if parts else "getactiverules"
    args = parts[1:]
    implication = force_implication
    if "implication" in args:
        implication = True
        args.remove("implication")
    if len(args) > 1:
        return api_response.error_response(name, _USAGE, "INVALID_PARAMS")
    account = args[0] if args else None
    try:
        import active_rules
        import active_rules_projection

        record = active_rules.get_active_rules(account=account)
        record = active_rules_projection.enrich(
            record, account=account, implication=implication)
    except Exception as exc:
        return api_response.error_response(
            name, f"Failed to derive active rules: {exc}",
            "INTERNAL_ERROR",
        )
    return api_response.success_response(name, record)
