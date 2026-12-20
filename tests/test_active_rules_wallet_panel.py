"""Bounty 02 wallet surface: the web-wallet "Rules on an account"
panel (web-wallet/active-rules.js) renders getactiverules /
checkruleeffect output.

Fixtures under tests/fixtures/checkruleeffect*.json and
getactiverules_presence.json are sample RPC envelopes produced by
active_rules_projection.enrich over injected spec text and engine
answers (the same shape the commands serve), not hand-invented
JSON. The render module runs in node, as in
test_web_wallet_preimage.py.

Wording guard under test: yes / in_part / unknown are the only
effect verdicts rendered. Non-implication, absence of exact text,
an unreadable running spec, a refusal, and even a hostile or buggy
server value (enforced: "no", wording asserting a negative) must
render as unknown/unproven -- the rendered HTML never contains a
negative verdict word.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PANEL_JS = ROOT / "web-wallet" / "active-rules.js"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not installed")

BANNED = re.compile(r"\binactive\b|\bnot\s+enforced\b|\bunenforced\b",
                    re.I)


def _node(script, payload=None):
    res = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(payload).encode() if payload is not None
        else None,
        capture_output=True, check=True, timeout=60)
    return res.stdout.decode()


def _render(data):
    script = (
        f"const panel = require({json.dumps(str(PANEL_JS))});\n"
        "const fs = require('fs');\n"
        "const data = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        "process.stdout.write(panel.renderActiveRules(data));\n")
    return _node(script, data)


def _fixture(name):
    env = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert env["status"] == "ok"
    return env["data"]


def test_checkruleeffect_renders_yes_in_part_unknown_both_sides():
    html = _render(_fixture("checkruleeffect.json"))
    assert "Rules on this account" in html
    assert "Enforced as written" in html          # u1, implied
    assert html.count("Enforced in part") == 2    # u2 exact, u3 kept
    assert "Effect unknown" in html               # u4, not implied
    assert "whether it still binds is unproven" in html
    # Both sides of a payment.
    assert "When you send" in html
    assert "every part must allow" in html
    assert "Part 1" in html
    assert "When you receive" in html
    assert "judged by the sender" in html
    # Guarded unit on this account is listed on the receiver side.
    assert "i12 = acctA" in html
    assert not BANNED.search(html)


def test_presence_only_read_never_invents_a_verdict():
    html = _render(_fixture("getactiverules_presence.json"))
    assert "In the running spec" in html
    assert "Kept inside a guarded alternative" in html
    assert "Effect unknown" in html
    assert "Enforced as written" not in html
    assert "Enforced in part" not in html
    assert not BANNED.search(html)


def test_unreadable_spec_is_unknown_not_absent():
    html = _render(_fixture("checkruleeffect_no_spec.json"))
    assert "could not be read" in html
    assert "unknown -- not absent" in html
    assert "Enforced" not in html
    assert not BANNED.search(html)


def test_refusal_renders_no_rows_and_no_absence():
    html = _render(_fixture("checkruleeffect_refusal.json"))
    assert "No rule view served" in html
    assert "anchor_mismatch" in html
    assert "ar-rule" not in html
    assert "says nothing about which rules bind" in html
    assert not BANNED.search(html)


def test_hostile_server_values_cannot_force_a_negative_verdict():
    data = _fixture("checkruleeffect.json")
    # A buggy/hostile server serving the verdict this surface must
    # never serve, plus wording asserting it, plus markup injection
    # through rule text and account.
    data["units"][0]["enforced"] = "no"
    data["units"][0]["implied"] = False
    data["wallet"]["as_sender"]["rules_sent"][0]["wording"] = (
        "This rule is inactive and not enforced.")
    data["units"][1]["rule_text"] = "<script>alert(1)</script>"
    data["wallet"]["account"] = '"><img src=x onerror=alert(1)>'
    html = _render(data)
    assert not BANNED.search(html)
    assert "Effect unknown" in html
    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_empty_account_does_not_prove_no_rule_constrains():
    data = _fixture("checkruleeffect.json")
    data["units"] = []
    data["wallet"]["as_sender"]["rules_sent"] = []
    data["wallet"]["as_sender"]["policy_parts"] = []
    html = _render(data)
    assert "does not prove no rule constrains" in html
    assert not BANNED.search(html)


def test_command_for_rejects_line_smuggling():
    script = (
        f"const panel = require({json.dumps(str(PANEL_JS))});\n"
        "const cases = ['acctA', 'a b', 'a\\nsendtx x', '', 'a;b',"
        " 'a'.repeat(300)];\n"
        "process.stdout.write(JSON.stringify(cases.map("
        "c => [panel.commandFor(c, true),"
        " panel.commandFor(c, false)])));\n")
    out = json.loads(_node(script))
    assert out[0] == ["checkruleeffect acctA",
                      "getactiverules acctA"]
    assert all(pair == [None, None] for pair in out[1:])


def test_panel_is_wired_into_the_web_wallet():
    index = (ROOT / "web-wallet" / "index.html").read_text(
        encoding="utf-8")
    app = (ROOT / "web-wallet" / "app.js").read_text(encoding="utf-8")
    assert 'id="active-rules-panel"' in index
    assert 'src="active-rules.js"' in index
    # Panel script loads before the module that uses it.
    assert index.index("active-rules.js") < index.index("app.js")
    assert "case 'checkruleeffect':" in app
    assert "case 'getactiverules':" in app
    assert "TauActiveRules" in app
