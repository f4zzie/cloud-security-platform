"""The safety net of the test suite itself: no host credentials, no way to a real cloud."""

from __future__ import annotations

import socket

import boto3
import pytest
from botocore.exceptions import HTTPClientError

from tests.conftest import NetworkBlocked


def test_only_dummy_credentials_are_visible() -> None:
    session = boto3.Session()
    credentials = session.get_credentials()
    assert credentials.access_key == credentials.secret_key == "testing"
    assert session.available_profiles == []


@pytest.mark.parametrize("address", [("sts.amazonaws.com", 443), ("169.254.169.254", 80), ("192.0.2.1", 443)])
def test_connections_out_of_the_host_fail(address: tuple[str, int]) -> None:
    with pytest.raises(NetworkBlocked), socket.create_connection(address, timeout=1):
        pass


def test_an_unmocked_aws_call_fails_before_it_leaves() -> None:
    with pytest.raises(HTTPClientError, match="test tried to resolve sts"):
        boto3.client("sts").get_caller_identity()
