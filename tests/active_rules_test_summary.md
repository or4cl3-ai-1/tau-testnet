# active_rules (Bounty 02 synthesis) — sandbox test summary

Sandbox-only record so numbers are checkable without a raw log.
**Stays out of any upstream PR.** Environment: sandbox venv,
Python 3.12 (repo targets 3.15), mock validator path, native Tau
engine absent, libp2p not installed — 98 test files fail collection,
all `ModuleNotFoundError: No module named 'libp2p'`. Full suite
still owed in Python 3.15 / libp2p-capable environment (CI).
`data/genesis.json` copied from `networks/tau-testnet-v2/` in both
checkouts (gitignored) before running.

## Focused

- `tests/test_active_rules_synthesis.py`: 23 passed.
- Synthesis + `tests/test_gettxstatus.py`: 34 passed.

## Full suite vs main baseline

`-p no:asyncio --continue-on-collection-errors`, same venv:

- Baseline main `813015b` (clean worktree): **138 failed, 4,882
  passed, 215 skipped, 121 errors** (442.77s).
- Branch `synthesis-b02` (round-2 fixes): **138 failed, 4,905
  passed, 215 skipped, 121 errors** (445.25s).

Delta is exactly the 23 synthesis tests (+23 passed); failed,
skipped, and error counts identical — no new failures, no fixed
failures claimed. Remaining failures/errors are pre-existing
sandbox limits (native module absent, libp2p collection, Python
3.12 vs 3.15), present on unmodified main.

Earlier summaries compared against branch commits (`82c6313` /
`2a3fd63`) and mislabelled one run; superseded by this baseline.
