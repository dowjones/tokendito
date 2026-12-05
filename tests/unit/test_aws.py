# vim: set filetype=python ts=4 sw=4
# -*- coding: utf-8 -*-
"""Unit tests, and local fixtures for AWS module."""

from datetime import datetime
from datetime import timezone
from unittest.mock import Mock

import pytest


def test_assert_credentials():
    """Test whether getting credentials works as expeted."""
    from tokendito import aws

    with pytest.raises(SystemExit) as err:
        aws.assert_credentials({})
    assert err.value.code == 1

    saml_response = {
        "Credentials": {
            "AccessKeyId": "pytest",
            "SecretAccessKey": "pytest",
            "SessionToken": "pytest",
        }
    }
    with pytest.raises(SystemExit) as err:
        aws.assert_credentials(role_response=saml_response)
    assert err.value.code == 1

    saml_response["AssumedRoleUser"] = {
        "Arn": "arn:aws:sts::123456789012:assumed-role/pytest/pytest",
        "AssumedRoleId": "AROAEXAMPLE:pytest",
    }
    ret = aws.assert_credentials(role_response=saml_response)
    assert "Arn" in ret and "UserId" in ret


def test_get_regions():
    """Test retrieval of available AWS regions."""
    from tokendito import aws

    ret = aws.get_regions()
    assert "us-east-1" in ret


def test_get_output_types():
    """Test getting AWS output types."""
    from tokendito import aws

    ret = aws.get_output_types()
    assert "json" in ret


def test_assume_role(mocker):
    """Test assuming role."""
    from tokendito import aws
    from tokendito.config import Config

    pytest_config = Config(
        okta={
            "username": "pytest",
            "password": "pytest",
            "org": "https://acme.okta.org/",
        }
    )
    role_arn = "0000000000000000000000000:role/testrole"
    session_name = "pytestsession"
    assumed_role_object = {
        "Credentials": {
            "AccessKeyId": "pytestaccesskey",
            "SecretAccessKey": "pytestsecretkey",
            "SessionToken": "pytestsessiontoken",
        }
    }
    mocker.patch("tokendito.aws.handle_assume_role", return_value=assumed_role_object)
    assert aws.assume_role(pytest_config, role_arn, session_name) == assumed_role_object
    mocker.patch("tokendito.aws.handle_assume_role", return_value={})
    with pytest.raises(SystemExit) as error:
        assert aws.assume_role(pytest_config, role_arn, session_name) == error


def test_handle_assume_role_success(requests_mock):
    """Test parsing a successful AssumeRoleWithSAML XML response."""
    from tokendito import aws

    body = """<?xml version="1.0"?>
<AssumeRoleWithSAMLResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithSAMLResult>
    <Credentials>
      <AccessKeyId>pytestaccesskey</AccessKeyId>
      <SecretAccessKey>pytestsecretkey</SecretAccessKey>
      <SessionToken>pytestsessiontoken</SessionToken>
      <Expiration>2026-01-01T00:00:00Z</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::123456789012:assumed-role/testrole/pytest</Arn>
      <AssumedRoleId>AROAEXAMPLE:pytest</AssumedRoleId>
    </AssumedRoleUser>
  </AssumeRoleWithSAMLResult>
</AssumeRoleWithSAMLResponse>"""
    requests_mock.post(aws.STS_ENDPOINT, text=body, status_code=200)

    ret = aws.handle_assume_role(
        "arn:aws:iam::123456789012:role/testrole",
        "arn:aws:iam::123456789012:saml-provider/pytest",
        b"cHl0ZXN0",
        3600,
        "Unable to assume role {}: {}",
    )
    assert ret["Credentials"]["AccessKeyId"] == "pytestaccesskey"
    assert ret["AssumedRoleUser"]["Arn"] == "arn:aws:sts::123456789012:assumed-role/testrole/pytest"
    # Expiration must stay a timezone-aware datetime, as botocore returned it,
    # because user.display_selected_role/utc_to_local depend on that.
    assert ret["Credentials"]["Expiration"] == datetime(2026, 1, 1, tzinfo=timezone.utc)

    from tokendito import user

    assert "pytest" in user.display_selected_role("pytest", ret)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2026-01-01T00:00:00Z", datetime(2026, 1, 1, tzinfo=timezone.utc)),
        ("2026-01-01T00:00:00.123Z", datetime(2026, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc)),
        ("2026-01-01T05:00:00+05:00", datetime(2026, 1, 1, tzinfo=timezone.utc)),
        ("", None),
        (None, None),
    ],
)
def test_parse_iso8601(value, expected):
    """Test STS timestamp parsing, including the 'Z' suffix on Python 3.10."""
    from tokendito import aws

    assert aws._parse_iso8601(value) == expected


def test_handle_assume_role_validation_error(requests_mock):
    """Test that a ValidationError response is treated as retryable."""
    from tokendito import aws

    body = """<?xml version="1.0"?>
<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>ValidationError</Code>
    <Message>The requested DurationSeconds exceeds the MaxSessionDuration for this role.</Message>
  </Error>
</ErrorResponse>"""
    requests_mock.post(aws.STS_ENDPOINT, text=body, status_code=400)

    ret = aws.handle_assume_role(
        "arn:aws:iam::123456789012:role/testrole",
        "arn:aws:iam::123456789012:saml-provider/pytest",
        b"cHl0ZXN0",
        43200,
        "Unable to assume role {}: {}",
    )
    assert ret == "continue"


def test_handle_assume_role_access_denied(requests_mock):
    """Test that an AccessDenied response exits with code 2."""
    from tokendito import aws

    body = """<?xml version="1.0"?>
<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>AccessDenied</Code>
    <Message>Not authorized to perform sts:AssumeRoleWithSAML</Message>
  </Error>
</ErrorResponse>"""
    requests_mock.post(aws.STS_ENDPOINT, text=body, status_code=403)

    with pytest.raises(SystemExit) as err:
        aws.handle_assume_role(
            "arn:aws:iam::123456789012:role/testrole",
            "arn:aws:iam::123456789012:saml-provider/pytest",
            b"cHl0ZXN0",
            3600,
            "Unable to assume role {}: {}",
        )
    assert err.value.code == 2


def test_select_assumeable_role_no_tiles():
    """Test exiting when there are no assumable roles."""
    from tokendito import aws

    tiles = [
        (
            "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456",
            "saml_response",
            "arn:aws:iam::000000000000:saml/name,arn:aws:iam::000000000000:role/name",
            "Tile Label",
        )
    ]
    with pytest.raises(SystemExit) as err:
        aws.select_assumeable_role(tiles)
    assert err.value.code == 1


def test_select_assumeable_role_returns_arn_and_tile(mocker):
    """Test the selected role ARN and its tile metadata are returned."""
    from tokendito import aws

    url = "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456"
    role = "arn:aws:iam::000000000000:role/name"
    provider = "arn:aws:iam::000000000000:saml/name"
    tiles = [(url, "saml_response", "saml", "Tile Label")]
    mocker.patch("tokendito.user.extract_arns", return_value={role: provider})
    mocker.patch("tokendito.user.select_role_arn", return_value=(role, url))
    mocker.patch("tokendito.aws.assume_role", return_value={"pytest": True})

    response, role_arn, tile = aws.select_assumeable_role(tiles)
    assert response == {"pytest": True}
    assert role_arn == role
    assert tile["label"] == "Tile Label"
    assert tile["saml_response_string"] == "saml_response"


@pytest.mark.parametrize("status_code", [(400), (401), (404), (500), (503)])
def test_authenticate_to_roles(status_code, monkeypatch):
    """Test if function return correct response."""
    from tokendito.aws import authenticate_to_roles
    from tokendito.config import Config
    import tokendito.http_client as http_client

    # Create a mock response object
    mock_response = Mock()
    mock_response.status_code = status_code
    mock_response.text = "response"

    # Use monkeypatch to replace the HTTP_client.get method with the mock
    monkeypatch.setattr(http_client.HTTP_client, "get", lambda *args, **kwargs: mock_response)

    pytest_config = Config(
        okta={
            "org": "https://acme.okta.org/",
        }
    )

    with pytest.raises(SystemExit):
        authenticate_to_roles(pytest_config, [("http://test.url.com", "")])
