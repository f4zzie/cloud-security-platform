"""An in-process AWS (moto). Two operations that moto lacks are added here, so that requests
still pass through the whole of botocore, including the read-only guard."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator

import pytest
from moto import mock_aws
from moto.iam.responses import IamResponse
from moto.ssm.responses import SimpleSystemManagerResponse

# moto preloads about 500 public images with their snapshots, and serialising them took four
# fifths of every collection. The lab creates each resource that a test looks at.
os.environ["MOTO_EC2_LOAD_DEFAULT_AMIS"] = "false"


def _simulated_aws(managed_policies: bool) -> Iterator[None]:
    def online(self: SimpleSystemManagerResponse) -> str:
        from moto.ec2.models import ec2_backends

        backend = ec2_backends[self.current_account][self.region]
        ids = [i.id for i in backend.all_instances()]
        return json.dumps(
            {"InstanceInformationList": [{"InstanceId": i, "PingStatus": "Online"} for i in ids]}
        )

    namespace = 'xmlns="https://iam.amazonaws.com/doc/2010-05-08/"'

    def generate(self: IamResponse) -> str:
        name = "GenerateServiceLastAccessedDetails"
        return f"<{name}Response {namespace}><{name}Result><JobId>{'j' * 36}</JobId></{name}Result></{name}Response>"

    def fetch(self: IamResponse) -> str:
        name = "GetServiceLastAccessedDetails"
        service = (
            "<member><ServiceName>Amazon S3</ServiceName><ServiceNamespace>s3</ServiceNamespace>"
            "<LastAuthenticated>2020-01-02T03:04:05Z</LastAuthenticated></member>"
        )
        stamp = "<JobCreationDate>2026-01-01T00:00:00Z</JobCreationDate><JobCompletionDate>2026-01-01T00:00:00Z</JobCompletionDate>"
        body = f"<JobStatus>COMPLETED</JobStatus><IsTruncated>false</IsTruncated><ServicesLastAccessed>{service}</ServicesLastAccessed>"
        return f"<{name}Response {namespace}><{name}Result>{body}{stamp}</{name}Result></{name}Response>"

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SimpleSystemManagerResponse, "describe_instance_information", online, raising=False)
        patch.setattr(IamResponse, "generate_service_last_accessed_details", generate, raising=False)
        patch.setattr(IamResponse, "get_service_last_accessed_details", fetch, raising=False)
        with mock_aws(config={"iam": {"load_aws_managed_policies": managed_policies}}):
            yield


@pytest.fixture
def aws() -> Iterator[None]:
    yield from _simulated_aws(managed_policies=True)


@pytest.fixture(scope="module")
def shared_lab() -> Iterator[dict[str, str]]:
    """One populated account for all tests of a module that only read from it."""
    from tests.integration.collectors.lab import populate

    simulated = _simulated_aws(managed_policies=False)
    next(simulated)
    yield populate(managed_policies=False)
    next(simulated, None)
