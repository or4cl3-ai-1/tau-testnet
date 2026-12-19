"""Bounty 02 two-node mined vertical slice (real Tau engine).

Two independent node processes (separate DBs, separate boots) mine
rule transactions through the real sendtx -> mempool -> createblock
path, sync by importing the peer's canonical blocks through
chain_state.process_new_block, fork, reorg to the heavier branch,
and restart/rebuild. At every step the getactiverules view served
by both nodes must be byte-identical canonical JSON, the orphaned
fork rule must vanish after reorg, and the restarted node's view
must equal its pre-restart view.

Honest limits: block exchange is by exported block JSON between
processes (no live gossip), header/eligibility verdicts are patched
(the subject is the active-rules view, not proposer proofs), the
in-process direct Tau interface is the same test double the
node_state fixture installs (the authority worker is the real
engine), and effect labels stay three-valued -- no
proven_effective is claimed by this slice.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _native_available():
    try:
        import tau_native
        tau_native.load_tau_module()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _native_available(), reason="native tau module not built")

RULE_X = "always ( o12[t]:bv[24] = i1[t]:bv[24] )."
RULE_Y = "always ( o13[t]:bv[24] = i1[t]:bv[24] )."
RULE_Z = "always ( o14[t]:bv[24] = i1[t]:bv[24] )."

_CHILD = r'''
import hashlib, json, os, sys, threading, time
os.environ["TAU_ENV"] = "test"
os.environ["TAU_FORCE_TEST"] = "0"
REPO = os.environ["SLICE_REPO"]
sys.path.insert(0, REPO)
os.chdir(REPO)

import config
config.set_database_path(os.environ["SLICE_DB"])
config.MINER_PRIVKEY = "0" * 63 + "1"
import db
db._db_conn = None
db.init_db()

import active_rules, chain_state
import tau_authority as auth
import tau_commit as tc
import tau_manager

# A child node process gets no conftest fixtures, so replicate the
# fake_engine fixture the in-process native tests boot under:
# createblock refuses to build a user_tx block until tau_ready is
# set, and nothing else in this process sets it (the authority
# worker's readiness is a separate event). Surface mirrors
# tests/conftest.py FakeEngine exactly.
class _DirectInterfaceDouble:
    def communicate(self, rule_text=None, target_output_stream_index=0,
                    input_stream_values=None, source="unknown",
                    apply_rules_update=True, node_generated=False):
        return "1"

    def communicate_multi(self, rule_text=None, input_stream_values=None,
                          source="unknown", apply_rules_update=True,
                          node_generated=False):
        return {1: "1", 6: "1", 7: "1"}

    def update_spec(self, new_spec):
        pass

    def get_current_spec(self):
        return "always o0[t] = 1."

    @staticmethod
    def preprocess_spec_text(spec_text):
        return (spec_text or "").replace("\n", " ")

tau_manager.tau_direct_interface = _DirectInterfaceDouble()
tau_manager.tau_test_mode = False
tau_manager._rules_handler = None
tau_manager.tau_ready.set()
from block import Block
from commands import createblock, sendtx
from commands.sendtx import _get_signing_message_bytes
from consensus.engine import TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from py_ecc.bls import G2Basic as bls

# The proposer pubkey in the header must match MINER_PRIVKEY (=1):
# createblock signs with the privkey, and ingest_block (the fork/reorg
# path) verifies the consensus proof against the header pubkey. The
# fast path never checked it, so sync passed while reorg import was
# refused as an unverifiable proof.
config.MINER_PUBKEY = bls.SkToPk(1).hex()

TauConsensusEngine.query_eligibility = lambda *a, **k: True
TauConsensusEngine.verify_block_header = lambda *a, **k: True

# Boot like a real node process over a persisted DB, every
# invocation: load_genesis provisions genesis on a fresh DB and
# restores balances/sequences/rules/lifecycle from the canonical
# snapshot on an existing one, and it records the genesis
# validators/quorum/eligibility/beneficiary that replay re-seeds
# from. Do NOT replace the lifecycle manager with an empty one
# after load: the rule-offer book and shared-rule counters it
# carries are bound into consensus_meta_hash, so a block mined
# from a wiped lifecycle commits a state hash that a genesis
# replay (which rebuilds that book from the earlier blocks)
# can never reproduce -- the reorg rebuild then aborts on the
# state-hash invariant and the head never moves (CI 50521860839:
# imported [False, True], reorg False).
chain_state._balances = {}
chain_state._sequence_numbers = {}
chain_state._application_rules_state = ""
chain_state._lifecycle_manager = ConsensusLifecycleManager()
chain_state.load_genesis("data/genesis.json")
chain_state._genesis_accounts_state = dict(chain_state._genesis_accounts_state)
# The one genesis value this slice must replace: the validator set.
# data/genesis.json pins a validator whose key the slice does not
# hold, and createblock's PoA gate refuses to propose for a miner
# outside active_validators -- silently, as {"message": ...} with
# no "error" key, so the mine "succeeds" and no block exists
# (CI 50523555868: a1 view empty). Make the slice miner the sole
# validator in BOTH places that feed consensus_meta_hash: the live
# lifecycle (mining/import parent snapshot) and the genesis seed a
# from-genesis replay re-seeds from (rebuild_state_from_blocks).
# Setting only the live set would commit block hashes replay
# cannot reproduce -- the same abort the wiped lifecycle caused;
# setting both, every boot, is idempotent across restart (the
# persisted set after block 1 is already {miner}) and replay
# reproduces the mined hashes exactly. Everything else the
# restored lifecycle carries (rule-offer book, shared-rule
# counters, quorum) stays untouched.
chain_state._lifecycle_manager.active_validators = {
    config.MINER_PUBKEY.lower()}
chain_state._lifecycle_manager.recompute_approval_threshold()
chain_state._genesis_active_validators = [config.MINER_PUBKEY.lower()]

SK = bls.KeyGen(b"slice_sender".ljust(32, b"_"))
PK = bls.SkToPk(SK).hex()
chain_state._balances.setdefault(PK, 1_000_000)
chain_state._genesis_accounts_state.setdefault(PK, 1_000_000)
chain_state._sequence_numbers.setdefault(PK, 0)

baseline = "always ( " + open("genesis.tau").read().strip() + " )."
owner = auth.AuthoritativeTauOwner(
    ready=threading.Event(), program_baseline=baseline)
auth.reset(owner)
tc.registry().discard()
env = dict(os.environ)
env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
owner.initialize(cwd=REPO, env=env, rebuild=auth.REBUILD_MISSING)
# Restart rebuild must restore balances/sequences from stored blocks;
# re-assert genesis sender only if the chain is still empty.
head = db.get_canonical_head()
if not head or head["header"]["block_number"] == 0:
    chain_state._balances[PK] = 1_000_000
    chain_state._sequence_numbers.setdefault(PK, 0)

def view_bytes():
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    return json.dumps(rec, sort_keys=True, separators=(",", ":"))

def export_blocks(path):
    blocks = db.get_canonical_blocks_at_or_after_height(1)
    with open(path, "w") as f:
        json.dump(blocks, f)

def mine(rule, seq):
    tx = {"tx_type": "user_tx", "sender_pubkey": PK,
          "sequence_number": seq,
          "expiration_time": int(time.time()) + 3600,
          "expire_at_height": 5000, "fee_limit": "100000",
          "operations": {"0": rule}}
    tx["signature"] = bls.Sign(SK, hashlib.sha256(
        _get_signing_message_bytes(tx)).digest()).hex()
    ans = sendtx.queue_transaction(json.dumps(tx), propagate=False)
    assert ans.get("ok"), ans
    out = createblock.create_block_from_mempool()
    # A refusal to propose (PoA gate, eligibility) returns
    # {"message": ...} with no "error" key; require an actual
    # block so a silent no-propose cannot pass as a mine again.
    assert "error" not in out and out.get("block_hash"), out
    return out

def import_blocks(path):
    results = []
    for payload in json.load(open(path)):
        blk = Block.from_dict(payload)
        results.append(bool(chain_state.process_new_block(blk)))
    return results

cmd = sys.argv[1]
result = {"cmd": cmd}
if cmd == "mine":
    result["mine"] = mine(sys.argv[2], int(sys.argv[3]))
    export_blocks(sys.argv[4])
elif cmd == "import":
    result["imported"] = import_blocks(sys.argv[2])
elif cmd == "reorg":
    result["imported"] = import_blocks(sys.argv[2])
    head_hash = sys.argv[3]
    if db.get_canonical_head()["block_hash"] != head_hash:
        result["reorg"] = chain_state.reorg_to(head_hash)
elif cmd == "view":
    pass
else:
    raise SystemExit(f"unknown cmd {cmd}")
result["head"] = db.get_canonical_head()["block_hash"]
result["height"] = db.get_canonical_head()["header"]["block_number"]
result["view"] = view_bytes()
print("SLICE_RESULT " + json.dumps(result))
sys.stdout.flush()
os._exit(0)  # native teardown can segfault; result already flushed
'''


def _run_node(tmp_path, name, *args):
    env = dict(os.environ)
    env["SLICE_REPO"] = str(REPO)
    env["SLICE_DB"] = str(tmp_path / f"{name}.sqlite")
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD, *args],
        capture_output=True, text=True, env=env, cwd=str(REPO),
        timeout=600)
    lines = [l for l in proc.stdout.splitlines()
             if l.startswith("SLICE_RESULT ")]
    assert lines, (proc.returncode, proc.stdout[-4000:], proc.stderr[-4000:])
    result = json.loads(lines[-1][len("SLICE_RESULT "):])
    # Surface the child's own verdict lines: a bare "reorg: False"
    # in CI output hides the rebuild abort reason the child logged.
    result["_log"] = [l for l in (proc.stdout + proc.stderr).splitlines()
                      if any(k in l for k in
                             ("ABORTED", "mismatch", "REFUSED", "ERROR",
                              "could not", "failed"))][-20:]
    return result


def _rules(view_json):
    rec = json.loads(view_json)
    assert rec["status"] == "complete", rec
    assert "inactive" not in view_json
    return {u["rule_text"] for u in rec["units"]}


def _assert_views_equal(left_json, right_json, label):
    """Byte-identical views, with the differing fields named on failure.

    A bare ``assert a == b`` on canonical JSON truncates the diff in
    CI output exactly where the node-local field hides; name every
    top-level key whose value differs instead.
    """
    if left_json == right_json:
        return
    left, right = json.loads(left_json), json.loads(right_json)
    diff = {k: {"left": left.get(k), "right": right.get(k)}
            for k in sorted(set(left) | set(right))
            if left.get(k) != right.get(k)}
    raise AssertionError(
        f"{label}: views differ in {sorted(diff)}: "
        + json.dumps(diff, sort_keys=True, default=str))


def test_two_node_mined_sync_fork_reorg_restart(tmp_path):
    a_blocks = str(tmp_path / "a_blocks.json")
    b_blocks = str(tmp_path / "b_blocks.json")

    # Node A mines rule X; node B syncs it. Views byte-identical.
    a1 = _run_node(tmp_path, "a", "mine", RULE_X, "0", a_blocks)
    assert _rules(a1["view"]) == {RULE_X}
    b1 = _run_node(tmp_path, "b", "import", a_blocks)
    assert b1["head"] == a1["head"], (b1["head"], a1["head"])
    _assert_views_equal(b1["view"], a1["view"], "sync")

    # Fork: B mines competing rule Y at the same height/sequence.
    b_fork = _run_node(tmp_path, "b", "mine", RULE_Y, "1", b_blocks)
    assert _rules(b_fork["view"]) == {RULE_X, RULE_Y}
    assert b_fork["head"] != a1["head"]

    # A extends its branch with rule Z; B reorgs to A's head.
    a2 = _run_node(tmp_path, "a", "mine", RULE_Z, "1", a_blocks)
    assert _rules(a2["view"]) == {RULE_X, RULE_Z}

    # B imports A's branch and reorgs: orphan Y vanishes, view == A.
    b2 = _run_node(tmp_path, "b", "reorg", a_blocks, a2["head"])
    assert b2["head"] == a2["head"], b2
    assert _rules(b2["view"]) == {RULE_X, RULE_Z}
    assert RULE_Y not in b2["view"]
    _assert_views_equal(b2["view"], a2["view"], "reorg")

    # Restart B (fresh process, rebuild from stored blocks): identical.
    b3 = _run_node(tmp_path, "b", "view")
    assert b3["head"] == a2["head"], (b3["head"], a2["head"])
    _assert_views_equal(b3["view"], a2["view"], "restart B")

    # Restart A likewise.
    a3 = _run_node(tmp_path, "a", "view")
    _assert_views_equal(a3["view"], a2["view"], "restart A")
