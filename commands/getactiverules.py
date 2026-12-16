"""Clear view of active rules (Bounty 02 synthesis).

Usage: getactiverules [account_pubkey]

Presence/coverage derived read-only from the canonical chain, cached
per head; attribution/outcomes from the minimal apply-time anchor.
Effect labels are three-valued; there is no inactive value. Refusals
are labelled (deadline_exceeded, anchor_mismatch), never partial.
"""
import api_response


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) > 2:
        return api_response.error_response(
            "getactiverules", "Usage: getactiverules [account_pubkey]",
            "INVALID_PARAMS",
        )
    account = parts[1] if len(parts) == 2 else None
    try:
        import active_rules

        record = active_rules.get_active_rules(account=account)
    except Exception as exc:
        return api_response.error_response(
            "getactiverules", f"Failed to derive active rules: {exc}",
            "INTERNAL_ERROR",
        )
    return api_response.success_response("getactiverules", record)
