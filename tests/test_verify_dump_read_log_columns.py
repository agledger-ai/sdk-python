"""The columns of a dump's read-log rows, held to what their envelopes sign.

A leaf signs who read (the key as the actor and as a digest), under which
filter, in which context and export batch, and for any reader but an agent the
org as the actor's owner. A tree head signs the log it is of.
"""

from __future__ import annotations

import pytest

from agledger.verify.verify_dump import verify_org_admin_reads_chains
from tests.dump_fixtures import (
    build_happy_dump,
    build_org_admin_read,
    build_org_admin_read_log,
    build_org_admin_reads_checkpoint,
)

ORG_1 = "0e000000-0000-4000-8000-000000000001"
ORG_2 = "0e000000-0000-4000-8000-000000000002"
OTHER_ORG = "0e000000-0000-4000-8000-000000000009"


@pytest.mark.parametrize(
    ("column", "value", "signed_field"),
    [
        ("caller_key_id", "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b", "reader_key_id"),
        ("filter_applied", "party-full", "filter_applied"),
        ("read_context", "export", "read_context"),
        ("export_batch_id", "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c", "export_batch_id"),
        ("org_id", OTHER_ORG, "actor owner_id (the org)"),
    ],
)
def test_an_edited_leaf_column_is_a_claim_mismatch(column: str, value: str, signed_field: str) -> None:
    dump, _ = build_happy_dump()
    # The second org's log is one leaf, so an edited org_id leaves no gap behind.
    leaves = [dict(leaf) for leaf in dump.org_admin_reads if leaf["org_id"] == ORG_2]
    leaves[0][column] = value
    report = verify_org_admin_reads_chains(leaves, [], dump.signing_keys)
    assert [f.code for f in report.failures] == ["TENANT_READ_CLAIM_MISMATCH"]
    assert f"the signed {signed_field} " in report.failures[0].message


def test_a_leaf_an_agent_wrote_signs_the_agent_as_its_owner_and_passes() -> None:
    dump, key = build_happy_dump()
    leaf = build_org_admin_read(
        "0e000000-0000-4000-8000-000000000003",
        0,
        key,
        actor_role="agent",
        actor_owner_id="0a000000-0000-4000-8000-00000000000a",
        filter_applied="party-full",
        read_context="interactive:record",
    )
    report = verify_org_admin_reads_chains([leaf], [], dump.signing_keys)
    assert report.failures == []
    assert report.leaf_count == 1


def test_a_tree_head_row_whose_log_id_is_not_the_log_it_signs_is_a_claim_mismatch() -> None:
    dump, _ = build_happy_dump()
    heads = [dict(head) for head in dump.org_admin_reads_checkpoints]
    heads[0]["log_id"] = OTHER_ORG
    report = verify_org_admin_reads_chains(dump.org_admin_reads, heads, dump.signing_keys)
    assert [f.code for f in report.failures] == ["TENANT_CHECKPOINT_CLAIM_MISMATCH"]
    assert "the signed sub (the log) " in report.failures[0].message


def test_a_tree_head_signed_for_one_org_on_another_orgs_leaves_is_a_claim_mismatch() -> None:
    dump, key = build_happy_dump()
    leaves = build_org_admin_read_log(OTHER_ORG, 3, key)
    # The root is of these leaves, and the head signs the first org as its log.
    head = {**build_org_admin_reads_checkpoint(ORG_1, leaves, key, 3), "org_id": OTHER_ORG}
    report = verify_org_admin_reads_chains(leaves, [head], dump.signing_keys)
    assert [f.code for f in report.failures] == ["TENANT_CHECKPOINT_CLAIM_MISMATCH"]
    assert "the signed sub (the org) " in report.failures[0].message
