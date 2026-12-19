"""Per-rule effect verdicts (Bounty 02): getactiverules with the
bounded implication questions always asked. See getactiverules."""
from commands import getactiverules


def execute(raw_command: str, container):
    return getactiverules.execute(
        raw_command, container, force_implication=True)
