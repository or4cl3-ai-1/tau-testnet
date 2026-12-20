"""Bounty 02 live-gossip vertical slice (real Tau engine, real libp2p).

Two independent node processes (separate DBs, separate boots, each
running the production NetworkService in its own Trio thread exactly
as server.py does) connect over loopback libp2p, complete the
handshake at genesis, and only then does node A mine a rule
transaction through sendtx -> mempool -> createblock.execute. The
mined block reaches node B solely through the production
pull-on-announce path:

    createblock.execute -> bus.get().broadcast_block
      -> GossipManager.publish on tau/blocks/2.0.0
      -> libp2p stream /tau/gossip/2.0.0
      -> B _handle_block_gossip -> _sync_and_ingest_from_peer
      -> header sync /tau/sync/2.0.0 + get_blocks /tau/blocks/2.0.0
      -> _ingest_blocks -> chain_state.ingest_block
         + maybe_update_canonical_head (reorg_to / process_new_block)

No block or transaction payload crosses the test's coordination
channel (stdin/stdout JSON lines carry only peer id/addrs, commands,
heads, views and recorded gossip events), and no exported block file
exists. The head re-announce heartbeat, peer advertisement and
bootstrap redial are disabled, and the peers connect before the
block exists, so neither heartbeat rescue nor handshake-triggered
sync can deliver it: the single gossip announce of the mined block
is the only trigger. Recorded events on both sides (A publish, B
block-gossip receive, B sync ingest, all keyed by
message_id="block:<hash>") are asserted, not just the end state.

After B's head reaches A's, the getactiverules view
(active_rules.get_active_rules canonical JSON, the same view the
two-node slice compares; the enriched RPC adds a projection_ms
timing field, so it is not byte-comparable) must be byte-identical
on both nodes.

Honest limits: loopback only, one block, no fork/reorg/restart
(that is test_active_rules_two_node_native.py), the rule tx itself
is admitted locally on A with propagate=False (tx gossip is not the
subject; block announce + sync is), gossip carries the announce
(headers/tip) and the block body is pulled over the sync streams --
that is the production design, not a full block in the gossip
payload -- header/eligibility verdicts are patched and the
in-process direct Tau interface is the conftest test double, as in
the two-node slice (the authority worker is the real engine), and
effect labels stay three-valued.
"""
import json
import os
import pathlib
import queue
import subprocess
import sys
import threading
import time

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
BLOCKS_TOPIC = "tau/blocks/2.0.0"

_CHILD = r'''
import hashlib, json, os, sys, threading, time, traceback
os.environ["TAU_ENV"] = "test"
os.environ["TAU_FORCE_TEST"] = "0"
# Isolate the trigger: no heartbeat re-announce rescue, no bootstrap
# redial. The one announce of the mined block must do the work.
os.environ["TAU_HEAD_REANNOUNCE_INTERVAL"] = "3600"
os.environ["TAU_BOOTSTRAP_REDIAL_INTERVAL"] = "0"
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

# Same boot as tests/test_active_rules_two_node_native.py: a child
# node process gets no conftest fixtures, so replicate fake_engine.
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
from commands import createblock, sendtx
from commands.sendtx import _get_signing_message_bytes
from consensus.engine import TauConsensusEngine
from consensus.governance import ConsensusLifecycleManager
from py_ecc.bls import G2Basic as bls

config.MINER_PUBKEY = bls.SkToPk(1).hex()
TauConsensusEngine.query_eligibility = lambda *a, **k: True
TauConsensusEngine.verify_block_header = lambda *a, **k: True

# Boot like a real node over a persisted DB; do not wipe the
# lifecycle after load_genesis, and replace the genesis validator
# set in both places that feed consensus_meta_hash. See the long
# comments in test_active_rules_two_node_native.py -- same reasons.
chain_state._balances = {}
chain_state._sequence_numbers = {}
chain_state._application_rules_state = ""
chain_state._lifecycle_manager = ConsensusLifecycleManager()
chain_state.load_genesis("data/genesis.json")
chain_state._genesis_accounts_state = dict(chain_state._genesis_accounts_state)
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
head = db.get_canonical_head()
if not head or head["header"]["block_number"] == 0:
    chain_state._balances[PK] = 1_000_000
    chain_state._sequence_numbers.setdefault(PK, 0)

# --- Production network service, evidence wrappers installed before
# start() so join_topic captures the wrapped block-gossip handler.
import multiaddr
import trio
from libp2p.peer.id import ID
from libp2p.peer.peerinfo import PeerInfo
from network import bus
from network.config import NetworkConfig
from network.service import NetworkService

events = []
events_lock = threading.Lock()

def record(event):
    with events_lock:
        events.append(event)

service = NetworkService(NetworkConfig(
    network_id="tau-gossip-slice",
    listen_addrs=[multiaddr.Multiaddr("/ip4/127.0.0.1/tcp/0")],
    allow_private_peer_addrs=True,
    genesis_hash=db.get_genesis_hash(),
    peer_advertisement_interval=0,
))

_orig_publish = service._gossip_manager.publish
async def _publish(topic, payload, message_id=None, **kwargs):
    record({"kind": "publish", "topic": topic,
            "message_id": message_id})
    return await _orig_publish(topic, payload, message_id, **kwargs)
service._gossip_manager.publish = _publish

_orig_block_gossip = service._handle_block_gossip
async def _block_gossip(envelope):
    payload = envelope.get("payload") or {}
    record({"kind": "block_gossip", "topic": envelope.get("topic"),
            "message_id": envelope.get("message_id"),
            "tip_hash": payload.get("tip_hash") or payload.get("block_hash"),
            "origin": envelope.get("origin")})
    return await _orig_block_gossip(envelope)
service._handle_block_gossip = _block_gossip

_orig_sync = service._sync_and_ingest_from_peer
async def _sync(peer_id, locator, stop=None, limit=2000):
    ingested = await _orig_sync(peer_id, locator, stop=stop, limit=limit)
    record({"kind": "sync_ingest", "peer_id": str(peer_id),
            "stop": stop, "ingested": ingested})
    return ingested
service._sync_and_ingest_from_peer = _sync

_orig_handshake = service._perform_handshake
async def _handshake(peer_id):
    await _orig_handshake(peer_id)
    record({"kind": "handshake_done", "peer_id": str(peer_id)})
service._perform_handshake = _handshake

# createblock.execute broadcasts through the bus registry, as in
# server.py; without this the mined block would never announce.
bus.register(service)

_net = {"token": None, "error": None}
_net_ready = threading.Event()

async def _net_main():
    _net["token"] = trio.lowlevel.current_trio_token()
    await service.start()
    _net_ready.set()
    await trio.sleep_forever()

def _net_thread():
    try:
        trio.run(_net_main)
    except BaseException:
        _net["error"] = traceback.format_exc()
        _net_ready.set()

threading.Thread(target=_net_thread, daemon=True,
                 name="network").start()
if not _net_ready.wait(120) or _net["error"]:
    print("GOSSIP_RESULT " + json.dumps(
        {"cmd": "ready", "error": _net["error"] or "network start timeout"}),
        flush=True)
    os._exit(1)

def listen_addrs():
    addrs = [str(a) for a in service.listen_addrs()]
    if not addrs:
        addrs = [str(a) for a in (service.host.get_addrs() or [])]
    return [a.split("/p2p/")[0] for a in addrs]

def head_info():
    head = db.get_canonical_head()
    return {"head": head["block_hash"] if head else None,
            "height": head["header"]["block_number"] if head else None}

def view_bytes():
    active_rules.reset_cache()
    rec = active_rules.get_active_rules()
    return json.dumps(rec, sort_keys=True, separators=(",", ":"))

def emit(result):
    print("GOSSIP_RESULT " + json.dumps(result), flush=True)

emit({"cmd": "ready", "peer_id": str(service.get_id()),
      "addrs": listen_addrs(), "genesis_hash": db.get_genesis_hash(),
      **head_info()})

async def _connect(peer_id, addrs):
    pid = ID.from_base58(peer_id)
    maddrs = [multiaddr.Multiaddr(a) for a in addrs]
    service.host.get_peerstore().add_addrs(pid, maddrs, 600)
    with trio.fail_after(30):
        await service.host.connect(PeerInfo(pid, maddrs))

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
    # execute(), not create_block_from_mempool(): execute is the
    # production path that broadcasts the block over gossip.
    resp = json.loads(createblock.execute("createblock", None))
    assert resp.get("status") == "ok", resp
    assert resp["data"].get("block_hash"), resp
    return resp["data"]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    cmd = req.get("cmd")
    result = {"cmd": cmd}
    try:
        if cmd == "connect":
            trio.from_thread.run(_connect, req["peer_id"], req["addrs"],
                                 trio_token=_net["token"])
        elif cmd == "mine":
            result["mine"] = mine(req["rule"], int(req["seq"]))
        elif cmd == "view":
            result["view"] = view_bytes()
        elif cmd in ("head", "events"):
            pass
        elif cmd == "quit":
            emit(result)
            os._exit(0)  # native teardown can segfault; result flushed
        else:
            raise ValueError(f"unknown cmd {cmd}")
    except BaseException:
        result["error"] = traceback.format_exc()[-4000:]
    result.update(head_info())
    result["peers"] = [str(p) for p in service.get_connected_peers()]
    with events_lock:
        result["events"] = list(events)
    emit(result)
os._exit(0)
'''


class _Node:
    """One long-lived node child process, driven over stdin/stdout.

    The channel carries coordination only (peer addr, commands,
    heads/views/events) -- never a block or tx payload.
    """

    def __init__(self, tmp_path, name):
        env = dict(os.environ)
        env["SLICE_REPO"] = str(REPO)
        env["SLICE_DB"] = str(tmp_path / f"{name}.sqlite")
        env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
        self.name = name
        self.proc = subprocess.Popen(
            [sys.executable, "-c", _CHILD],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, env=env, cwd=str(REPO))
        self._results = queue.Queue()
        self._log = []
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        self.ready = self._await("ready", timeout=300)

    def _pump_stdout(self):
        for line in self.proc.stdout:
            if line.startswith("GOSSIP_RESULT "):
                self._results.put(json.loads(line[len("GOSSIP_RESULT "):]))
            elif line.strip():
                self._log.append(line.rstrip())

    def _pump_stderr(self):
        for line in self.proc.stderr:
            self._log.append(line.rstrip())

    def _await(self, cmd, timeout):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(
                    f"node {self.name}: timeout waiting for {cmd!r}; "
                    f"rc={self.proc.poll()}; log tail:\n"
                    + "\n".join(self._log[-40:]))
            try:
                result = self._results.get(timeout=min(remaining, 5))
            except queue.Empty:
                if self.proc.poll() is not None:
                    raise AssertionError(
                        f"node {self.name} exited rc={self.proc.returncode} "
                        f"waiting for {cmd!r}; log tail:\n"
                        + "\n".join(self._log[-40:]))
                continue
            assert result.get("cmd") == cmd, (self.name, result)
            assert "error" not in result, (
                self.name, result["error"], "\n".join(self._log[-40:]))
            return result

    def call(self, cmd, timeout=300, **kwargs):
        self.proc.stdin.write(json.dumps({"cmd": cmd, **kwargs}) + "\n")
        self.proc.stdin.flush()
        return self._await(cmd, timeout)

    def wait_event(self, kind, timeout=120, **match):
        deadline = time.monotonic() + timeout
        while True:
            result = self.call("events", timeout=60)
            for event in result["events"]:
                if event.get("kind") == kind and all(
                        event.get(k) == v for k, v in match.items()):
                    return event, result
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"node {self.name}: no {kind} event matching {match}; "
                    f"events={result['events']}; peers={result['peers']}; "
                    f"log tail:\n" + "\n".join(self._log[-40:]))
            time.sleep(0.5)

    def close(self):
        try:
            if self.proc.poll() is None:
                self.call("quit", timeout=30)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=30)
        except Exception:
            self.proc.kill()
            self.proc.wait(timeout=30)


def _rules(view_json):
    rec = json.loads(view_json)
    assert rec["status"] == "complete", rec
    assert "inactive" not in view_json
    return {u["rule_text"] for u in rec["units"]}


def _assert_views_equal(left_json, right_json, label):
    if left_json == right_json:
        return
    left, right = json.loads(left_json), json.loads(right_json)
    diff = {k: {"left": left.get(k), "right": right.get(k)}
            for k in sorted(set(left) | set(right))
            if left.get(k) != right.get(k)}
    raise AssertionError(
        f"{label}: views differ in {sorted(diff)}: "
        + json.dumps(diff, sort_keys=True, default=str))


def test_mined_rule_block_reaches_peer_via_live_gossip(tmp_path):
    a = _Node(tmp_path, "a")
    try:
        b = _Node(tmp_path, "b")
        try:
            _run_slice(a, b)
        finally:
            b.close()
    finally:
        a.close()


def _run_slice(a, b):
    # Both nodes boot at the same genesis, listening on loopback.
    assert a.ready["genesis_hash"] == b.ready["genesis_hash"]
    assert a.ready["addrs"] and b.ready["addrs"], (a.ready, b.ready)
    assert a.ready["peer_id"] != b.ready["peer_id"]
    b_before = b.call("view")
    assert RULE_X not in b_before["view"]

    # Connect and finish both handshakes BEFORE the block exists, so
    # handshake-triggered sync cannot be what delivers it.
    a.call("connect", peer_id=b.ready["peer_id"], addrs=b.ready["addrs"])
    a.wait_event("handshake_done", peer_id=b.ready["peer_id"])
    _, b_connected = b.wait_event("handshake_done",
                                  peer_id=a.ready["peer_id"])
    assert a.ready["peer_id"] in b_connected["peers"]
    assert b_before["head"] == b_connected["head"]

    # A mines the rule block; createblock.execute announces it.
    a_mined = a.call("mine", rule=RULE_X, seq=0)
    block_hash = a_mined["mine"]["block_hash"]
    assert a_mined["head"] == block_hash
    assert a_mined["height"] == 1
    a_view = a.call("view")["view"]
    assert _rules(a_view) == {RULE_X}

    # A actually published the announce on the blocks topic.
    publish, _ = a.wait_event(
        "publish", topic=BLOCKS_TOPIC,
        message_id=f"block:{block_hash}")

    # B receives that exact announce over the gossip stream...
    gossip, _ = b.wait_event(
        "block_gossip", topic=BLOCKS_TOPIC,
        message_id=f"block:{block_hash}", tip_hash=block_hash)
    assert gossip["origin"] == a.ready["peer_id"]

    # ...and pulls + ingests the block through the sync path.
    deadline = time.monotonic() + 300
    while True:
        b_head = b.call("head", timeout=60)
        if b_head["head"] == block_hash:
            break
        assert time.monotonic() < deadline, (
            f"B head stuck at {b_head['head']} (height "
            f"{b_head['height']}), want {block_hash}; "
            f"events={b_head['events']}")
        time.sleep(1)
    assert b_head["height"] == 1
    syncs = [e for e in b_head["events"]
             if e.get("kind") == "sync_ingest"
             and e.get("stop") == block_hash]
    assert syncs and syncs[-1]["ingested"] >= 1, b_head["events"]

    # The getactiverules views are byte-identical.
    b_view = b.call("view")["view"]
    assert _rules(b_view) == {RULE_X}
    _assert_views_equal(b_view, a_view, "live gossip sync")
