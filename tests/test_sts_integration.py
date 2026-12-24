import os
from datetime import UTC, datetime, timedelta

import pytest

from attested_changes import BotoSts, Credentials

ROLE_VARIABLE = "ATTESTED_CHANGES_STS_ROLE_ARN"


@pytest.mark.skipif(not os.environ.get(ROLE_VARIABLE), reason=f"{ROLE_VARIABLE} is not set")
def test_assume_role_against_sts():
    """Calls real STS. Needs boto3 and an AWS profile the owner controls.

    The profile must be allowed to assume the role named in
    ``ATTESTED_CHANGES_STS_ROLE_ARN``. Use a sandbox role only.
    """
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": ["*"]}],
    }
    found = BotoSts().assume(os.environ[ROLE_VARIABLE], "attested-changes-test", policy, 900)
    assert isinstance(found, Credentials)
    assert found.access_key_id.startswith("ASIA")
    # A minute of allowance for this machine's clock.
    now = datetime.now(UTC)
    assert now < found.expiration <= now + timedelta(seconds=900 + 60)
