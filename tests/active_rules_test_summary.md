# active_rules (Bounty 02 synthesis) — sandbox test summary

Recorded so the numbers are checkable without a raw log in the repo.
Environment: sandbox venv, Python 3.12 (repo targets 3.15), mock
validator path, native Tau engine absent, libp2p not installed
(`libp2p==0.8.0` pins an older fastecdsa needing GMP headers absent
in the sandbox) — 98 test files fail collection, all
`ModuleNotFoundError: No module named 'libp2p'`. Full suite still
owed in a Python 3.15 / libp2p-capable environment (CI).

## Focused

- `tests/test_active_rules_synthesis.py`: 17 passed.
- Synthesis + `tests/test_gettxstatus.py`: 28 passed.

## Full suite (`-p no:asyncio --continue-on-collection-errors`)

- Before review fixes (commit 2a3fd63): 139 failed, 4,894 passed,
  215 skipped, 121 errors. Baseline on unmodified 82c6313 in the
  same venv: 139 failed, 4,889 passed, 215 skipped, 121 errors;
  failed/error lists byte-identical. One of the 139 was this
  branch's own (`active_rules` missing from `pyproject.toml`
  py-modules), fixed in 2a3fd63.
- After review fixes: **138 failed, 4,899 passed, 215 skipped,
  121 errors** (443.76s). The delta vs the pre-fix run is exactly
  the packaging fix (-1 failed) and the 4 new review tests
  (+4 passed, plus the +1 packaging pass): no new failures.
  Remaining failures/errors are pre-existing sandbox limits
  (native module absent, libp2p collection, genesis/balance
  assumptions), unchanged from baseline.
