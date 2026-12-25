import os

import pytest

from attested_changes import AwsReader, BotoSts

ROLE_VARIABLE = "ATTESTED_CHANGES_VERIFIER_ROLE_ARN"


@pytest.mark.skipif(not os.environ.get(ROLE_VARIABLE), reason=f"{ROLE_VARIABLE} is not set")
def test_read_security_groups_from_aws():
    """Calls real STS and EC2. Needs boto3 and an AWS profile the owner controls.

    The profile must be allowed to assume the role named in
    ``ATTESTED_CHANGES_VERIFIER_ROLE_ARN``. Use a sandbox role only.
    """
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups"], "Resource": ["*"]}
        ],
    }
    credentials = BotoSts().assume(
        os.environ[ROLE_VARIABLE], "attested-changes-verifier-test", policy, 900
    )
    found = AwsReader(credentials, "us-east-1").read("ec2.describe_security_groups", {})
    assert isinstance(found["SecurityGroups"], list)
