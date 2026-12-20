"""Governance activation attribution over the canonical chain.

Mock/local path only: block dicts are built in-process, the db
loader is a fake module. No engine, no node, no network.
"""
import active_rules_governance as gov
from consensus.serialization import compute_update_id

ALICE = "aa" * 48
BOB = "bb" * 48
CAROL = "cc" * 48
TEXT = "always o6[t] = {1}:bv[8]."
TEXT2 = "always o7[t] = {1}:bv[8]."


def _block(height, txs=(), prev=None):
    return {
        "block_hash": f"hash{height}",
        "header": {"block_number": height,
                   "previous_hash": prev if prev is not None
                   else f"hash{height - 1}"},
        "transactions": list(txs),
    }


def _chain(specs):
    """specs: list of tx-lists, heights 0..n-1, linked."""
    return [_block(h, txs) for h, txs in enumerate(specs)]


def _update(sender, revisions, activate_at, patch=None):
    tx = {"tx_type": "consensus_rule_update",
          "sender_pubkey": sender,
          "rule_revisions": list(revisions),
          "activate_at_height": activate_at}
    if patch is not None:
        tx["host_contract_patch"] = patch
    return tx


def _vote(sender, update_id, approve=True):
    return {"tx_type": "consensus_rule_vote",
            "sender_pubkey": sender,
            "update_id": update_id,
            "approve": approve}


def _uid(revisions, activate_at, patch=None):
    return compute_update_id(list(revisions), activate_at,
                             patch).hex()


def test_first_sender_credit_and_same_text_as_earlier_update():
    uid_a = _uid([TEXT], 10)
    uid_b = _uid([TEXT], 12)  # same text, later height: new id
    assert uid_a != uid_b
    out = gov.governance_attribution(_chain([
        [],
        [_update(ALICE, [TEXT], 10)],
        [_update(BOB, [TEXT], 12), _vote(CAROL, uid_b)],
        [_vote(BOB, uid_a)],
    ]))
    assert out["head"] == {"height": 3, "hash": "hash3"}
    assert out["counts"]["distinct_update_ids"] == 2
    (rev,) = out["revisions"]
    assert rev["text"] == TEXT
    assert rev["first_sender"] == ALICE
    assert rev["first_seen"]["proposed_height"] == 1
    assert rev["senders"] == sorted([ALICE, BOB])
    first, second = rev["occurrences"]
    assert first["credit"] == "first_sender"
    assert first["same_text_as"] is None
    assert first["proposed_height"] == 1
    assert first["activate_at_height"] == 10
    assert second["credit"] == "same_text_as_earlier_update"
    assert second["same_text_as"]["sender"] == ALICE
    assert second["same_text_as"]["update_id"] == uid_a
    assert second["same_text_as"]["proposed_height"] == 1
    # Votes link per update_id, not per text.
    assert first["votes"]["counted_approving_voters"] == [BOB]
    assert second["votes"]["counted_approving_voters"] == [CAROL]
    assert rev["votes"]["counted_approving_voters_union"] == \
        sorted([BOB, CAROL])
    assert rev["status"] == "pending_activation"
    assert rev["earliest_activate_at_height"] == 10


def test_update_id_derivation_excludes_sender_duplicate_keeps_credit():
    uid = _uid([TEXT], 5)
    out = gov.governance_attribution(_chain([
        [],
        [_update(ALICE, [TEXT], 5)],
        [_update(BOB, [TEXT], 5), _vote(CAROL, uid)],
    ]))
    assert out["update_id_derivation"]["derivable"] is True
    assert out["update_id_derivation"]["votes_linkable"] is True
    assert out["counts"]["update_txs"] == 2
    assert out["counts"]["distinct_update_ids"] == 1
    assert out["counts"]["duplicate_update_submissions"] == 1
    first, dup = out["updates"]
    assert first["update_id"] == dup["update_id"] == uid
    assert first["first_submission_of_update_id"] is True
    assert dup["first_submission_of_update_id"] is False
    assert dup["duplicate_of"]["sender"] == ALICE
    # Same counted votes on both rows; credit stays with Alice.
    assert dup["votes"]["counted_approving_voters"] == [CAROL]
    (rev,) = out["revisions"]
    assert rev["first_sender"] == ALICE
    assert rev["occurrence_count"] == 2


def test_status_boundary_and_no_activation_claim():
    blocks = _chain([
        [],
        [_update(ALICE, [TEXT], 3)],
        [],
        [],
    ])
    at_head_2 = gov.governance_attribution(blocks, head_height=2)
    assert at_head_2["updates"][0]["status"] == "pending_activation"
    assert at_head_2["prefix"]["excluded_beyond_head_blocks"] == 1
    at_head_3 = gov.governance_attribution(blocks)
    row = at_head_3["updates"][0]
    assert row["status"] == "activation_height_reached"
    assert at_head_3["revisions"][0]["status"] == \
        "activation_height_reached"
    # Height reached is never dressed up as engine activation.
    statuses = {r["status"] for r in at_head_3["updates"]} | \
        {r["status"] for r in at_head_3["revisions"]}
    assert statuses <= {"pending_activation",
                        "activation_height_reached"}
    assert "does not prove" in at_head_3["activation_honesty"]
    assert "expires to archival" in at_head_3["activation_honesty"]


def test_vote_counting_exclusions_are_reported_not_folded():
    uid = _uid([TEXT], 9)
    unknown = "00" * 32
    out = gov.governance_attribution(_chain([
        [_vote(CAROL, uid)],               # before proposal
        [_update(ALICE, [TEXT], 9)],
        [_vote(BOB, uid), _vote(BOB, uid),  # duplicate voter
         _vote(CAROL, uid, approve=False),
         _vote(ALICE, unknown)],
    ]))
    votes = out["updates"][0]["votes"]
    assert votes["vote_txs"] == 4
    assert votes["approving_vote_txs"] == 3
    assert votes["non_approving_vote_txs"] == 1
    assert votes["non_approving_voters"] == [CAROL]
    assert votes["votes_before_first_proposal_txs"] == 1
    assert votes["counted_approving_voters"] == [BOB]
    assert votes["counted_approving_voter_count"] == 1
    assert votes["duplicate_approving_vote_txs"] == 1
    assert votes["voters"] == [{
        "voter": BOB, "first_counted_vote_height": 2,
        "counted_vote_txs": 2}]
    (unlinked,) = out["unlinked_votes"]
    assert unlinked["update_id"] == unknown
    assert unlinked["vote_txs"] == 1
    assert out["counts"]["unlinked_vote_txs"] == 1
    assert "not_a_lifecycle_tally" in out["vote_counting"]


def test_orphan_fork_block_excluded_by_prefix_verification():
    fork_update = _update(BOB, [TEXT2], 4)
    blocks = _chain([
        [],
        [_update(ALICE, [TEXT], 4)],
        [],
    ])
    # Orphan fork block at height 2 (wrong parent), then a block
    # that would have followed the real chain: both are past the
    # first linkage break and must not be attributed.
    blocks.append(_block(2, [fork_update], prev="forkparent"))
    blocks.append(_block(3, [_vote(CAROL, _uid([TEXT], 4))]))
    out = gov.governance_attribution(blocks)
    assert out["prefix"]["blocks_scanned"] == 3
    assert out["prefix"]["truncated"] is True
    assert out["prefix"]["excluded_suffix_blocks"] == 2
    assert [r["text"] for r in out["revisions"]] == [TEXT]
    assert out["counts"]["update_txs"] == 1
    assert out["counts"]["vote_txs"] == 0
    assert out["head"]["height"] == 2


def test_derive_reads_canonical_path_only():
    canonical = _chain([[], [_update(ALICE, [TEXT], 2)], []])

    class FakeDb:
        def get_canonical_blocks_at_or_after_height(self, height):
            assert height == 0
            return canonical

        def get_all_blocks(self):  # fork-inclusive: must not run
            raise AssertionError("get_all_blocks called")

    out = gov.derive(db_module=FakeDb())
    assert out["source"].startswith(
        "db.get_canonical_blocks_at_or_after_height(0)")
    assert out["revisions"][0]["first_sender"] == ALICE
    assert out["updates"][0]["status"] == \
        "activation_height_reached"


def test_multi_revision_update_votes_are_whole_update():
    uid = _uid([TEXT, TEXT2], 6)
    out = gov.governance_attribution(_chain([
        [],
        [_update(ALICE, [TEXT, TEXT2], 6), _vote(BOB, uid)],
    ]))
    assert [r["text"] for r in out["revisions"]] == [TEXT, TEXT2]
    for rev in out["revisions"]:
        assert rev["votes"]["vote_scope"] == "whole_update"
        assert rev["votes"]["counted_approving_voters_union"] == \
            [BOB]
        assert rev["occurrences"][0]["votes"]["vote_scope"] == \
            "whole_update"
    assert out["counts"]["distinct_update_ids"] == 1


def test_exact_text_only_whitespace_variant_is_different_text():
    out = gov.governance_attribution(_chain([
        [],
        [_update(ALICE, [TEXT], 5)],
        [_update(BOB, [TEXT + " "], 5)],
    ]))
    assert len(out["revisions"]) == 2
    variant = out["revisions"][1]
    assert variant["first_sender"] == BOB
    assert variant["occurrences"][0]["same_text_as"] is None


def test_malformed_and_underivable_rows_do_not_crash_or_link():
    out = gov.governance_attribution(_chain([
        [],
        [{"tx_type": "consensus_rule_update",
          "sender_pubkey": ALICE,
          "rule_revisions": "not-a-list",
          "activate_at_height": 5},
         _update(BOB, [TEXT, 42], 5),  # non-str revision
         {"tx_type": "consensus_rule_vote",
          "sender_pubkey": CAROL,
          "update_id": "zz",
          "approve": True},
         {"tx_type": "user_tx", "sender_pubkey": ALICE}],
    ]))
    kinds = [m["kind"] for m in out["malformed"]]
    assert kinds == ["consensus_rule_update", "rule_revision",
                     "consensus_rule_vote"]
    (row,) = out["updates"]
    assert row["update_id"] is None
    assert row["update_id_derivable"] is False
    assert "cannot be linked" in \
        row["update_id_underivable_reason"]
    (rev,) = out["revisions"]
    assert rev["first_sender"] == BOB
    assert rev["occurrences"][0]["votes"][
        "update_id_derivable"] is False
    assert out["counts"]["distinct_update_ids"] == 0


def test_missing_sender_is_none_not_invented():
    tx = _update(ALICE, [TEXT], 5)
    del tx["sender_pubkey"]
    out = gov.governance_attribution(_chain([[], [tx]]))
    assert out["updates"][0]["sender"] is None
    assert out["revisions"][0]["first_sender"] is None
    assert out["revisions"][0]["senders"] == []


def test_patch_changes_update_id_and_is_reported():
    patch = {"fee_beneficiary": CAROL}
    uid_plain = _uid([TEXT], 5)
    uid_patched = _uid([TEXT], 5, patch)
    assert uid_plain != uid_patched
    out = gov.governance_attribution(_chain([
        [],
        [_update(ALICE, [TEXT], 5, patch=patch),
         _vote(BOB, uid_patched), _vote(CAROL, uid_plain)],
    ]))
    (row,) = out["updates"]
    assert row["update_id"] == uid_patched
    assert row["host_contract_patch"] == patch
    assert row["votes"]["counted_approving_voters"] == [BOB]
    assert [u["update_id"] for u in out["unlinked_votes"]] == \
        [uid_plain]


def test_empty_chain_and_as_of_before_first_proposal():
    out = gov.governance_attribution([])
    assert out["head"] is None
    assert out["as_of_head_height"] is None
    assert out["revisions"] == [] and out["updates"] == []
    assert out["prefix"]["blocks_scanned"] == 0

    blocks = _chain([[], [_update(ALICE, [TEXT], 2)], []])
    early = gov.governance_attribution(blocks, head_height=0)
    assert early["head"]["height"] == 0
    assert early["updates"] == []
    assert early["prefix"]["excluded_beyond_head_blocks"] == 2
