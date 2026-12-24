from attested_changes import (
    Plan,
    Step,
    call_digest,
    canonical_json,
    plan_hash,
    step_digest,
)

PINNED = {
    "ticket": "CHG-0001",
    "steps": [{"id": "tag-bucket", "tool": "s3.put_tag", "args": {"bucket": "demo", "n": 1}}],
    "checks": [
        {
            "id": "tag-set",
            "tool": "s3.get_tags",
            "args": {"bucket": "demo"},
            "select": "TagSet[0].Value",
            "expect": {"op": "equals", "value": "yes"},
        }
    ],
    "description": "pinned",
}
PINNED_BYTES = (
    b'{"checks":[{"args":{"bucket":"demo"},"expect":{"op":"equals","value":"yes"},'
    b'"id":"tag-set","select":"TagSet[0].Value","tool":"s3.get_tags"}],'
    b'"description":"pinned",'
    b'"steps":[{"args":{"bucket":"demo","n":1},"id":"tag-bucket","tool":"s3.put_tag"}],'
    b'"ticket":"CHG-0001"}'
)
PINNED_HASH = "93c477f74cd28017fc54aa5f2f02bed138c58f02cd5dcc1cfce2711fbe609490"


def test_pinned_plan_hash():
    plan = Plan.from_dict(PINNED)
    assert canonical_json(plan.to_dict()) == PINNED_BYTES
    assert plan_hash(plan) == PINNED_HASH


def test_step_and_call_digests_match_for_identical_args():
    step = Step("a", "t", {"x": 1, "y": [2]})
    assert step_digest("h", 0, step) == call_digest("h", 0, "t", {"y": [2], "x": 1})


def test_digest_changes_with_each_input():
    base = step_digest("h", 0, Step("a", "t", {"x": 1}))
    others = [
        call_digest("h", 0, "t", {"x": 2}),
        call_digest("h", 0, "t", {"x": 1.0}),
        call_digest("h", 0, "t", {"x": True}),
        call_digest("h", 0, "u", {"x": 1}),
        call_digest("h", 1, "t", {"x": 1}),
        call_digest("i", 0, "t", {"x": 1}),
    ]
    assert base not in others
    assert len(set(others)) == len(others)
