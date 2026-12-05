# vim: set filetype=python ts=4 sw=4
# -*- coding: utf-8 -*-
r"""Contract tests for the Okta and AWS response parsers.

The tests in test_okta.py use minimal one-line snippets. These tests feed whole,
sanitized pages shaped like the ones Okta and AWS actually return through the
parsers, so a change in how a parser handles real markup is caught here.

Details from the real responses that the fixtures keep on purpose:

- Okta hex-escapes every non-alphanumeric character in form attribute values,
  including the form ``action`` URL and the ``=``, ``+`` and ``/`` characters of
  the base64 ``SAMLResponse``.
- The ``stateToken`` on sign-in and step-up pages is a JavaScript string literal
  with ``-`` written as ``\x2D``.
- Role ARNs are ``provider,role`` pairs inside namespaced, typed
  ``saml2:AttributeValue`` elements, and an assertion can carry several of them.
- Pages contain more than one ``<script nonce=...>`` tag.

All identifiers are fake: ``example.okta.com``, AWS accounts ``123456789012`` and
``210987654321``, and ``pytest.user@example.com``. To refresh a fixture from a
real capture, replace every token, ID, account number, name and signature before
committing it.
"""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from tokendito.config import Config
from tokendito.http_client import HTTP_client

FIXTURES = Path(__file__).parent / "fixtures" / "okta"

ADMIN_ROLE = "arn:aws:iam::123456789012:role/PytestAdmin"
ADMIN_PROVIDER = "arn:aws:iam::123456789012:saml-provider/Okta"
READONLY_ROLE = "arn:aws:iam::210987654321:role/PytestReadOnly"
READONLY_PROVIDER = "arn:aws:iam::210987654321:saml-provider/Okta"


def load(name):
    """Read a fixture file as text."""
    return (FIXTURES / name).read_text(encoding="utf-8")


@pytest.fixture
def saml_post_page():
    """Return the Okta app SSO page that auto-posts the SAML assertion to AWS."""
    return load("app_sso_saml_post.html")


@pytest.fixture
def saml_assertion():
    """Return the decoded SAML assertion embedded in saml_post_page."""
    return load("saml_assertion.xml").rstrip("\n")


def test_fixture_is_entity_encoded(saml_post_page):
    """Guard the fixture itself: it must keep Okta's hex-escaping, or the tests below prove less."""
    assert 'action="https&#x3a;&#x2f;&#x2f;signin' in saml_post_page
    assert "&#x3d;" in saml_post_page or "&#x2b;" in saml_post_page or "&#x2f;" in saml_post_page


def test_extract_saml_response_decodes_entities_and_base64(saml_post_page, saml_assertion):
    """The SAMLResponse value is entity-decoded, then base64-decoded, byte for byte."""
    from tokendito import okta

    assert okta.extract_saml_response(saml_post_page) == saml_assertion


def test_extract_saml_response_raw_is_clean_base64(saml_post_page, saml_assertion):
    """With raw=True the base64 comes back without HTML entities, ready to re-post."""
    import base64

    from tokendito import okta

    raw = okta.extract_saml_response(saml_post_page, raw=True)
    assert "&#x" not in raw
    assert base64.b64decode(raw).decode("utf-8") == saml_assertion


def test_extract_form_post_url_decodes_entities(saml_post_page):
    """The hex-escaped form action decodes to the AWS SAML endpoint."""
    from tokendito import okta

    assert okta.extract_form_post_url(saml_post_page) == "https://signin.aws.amazon.com/saml"


def test_extract_saml_relaystate_decodes_entities(saml_post_page):
    """The hex-escaped RelayState decodes to the original URL."""
    from tokendito import okta

    assert (
        okta.extract_saml_relaystate(saml_post_page)
        == "https://console.aws.amazon.com/?region=us-east-1"
    )


def test_saml_post_page_has_no_state_token(saml_post_page):
    """A page that already carries a SAML assertion must not look like a step-up page."""
    from tokendito import okta

    assert okta.extract_state_token(saml_post_page) is None


def test_extract_state_token_unescapes_js_literal():
    r"""Unescape the stateToken JS literal (\x2D becomes -)."""
    from tokendito import okta

    page = load("signin_step_up.html")
    assert okta.extract_state_token(page) == "02abcDEF-ghiJKL_mno-pqr"
    # A step-up page has no assertion yet; aws.authenticate_to_roles relies on this
    # to decide between "use the assertion" and "do step-up auth".
    assert okta.extract_saml_response(page) is None


@pytest.mark.parametrize(
    "fixture,nonce",
    [
        ("app_sso_saml_post.html", "CONTRACT_NONCE_123"),
        ("signin_step_up.html", "CONTRACT_NONCE_456"),
    ],
)
def test_get_nonce_from_real_page(mocker, fixture, nonce):
    """get_nonce returns the first script nonce on a page with several script tags."""
    from tokendito import okta

    response = Mock()
    response.text = load(fixture)
    mocker.patch.object(HTTP_client, "get", return_value=response)

    assert okta.get_nonce("https://example.okta.com") == nonce


def test_extract_arns_from_real_assertion(saml_assertion):
    """Every provider,role pair in the assertion is found and keyed by role."""
    from tokendito import user

    assert user.extract_arns(saml_assertion) == {
        ADMIN_ROLE: ADMIN_PROVIDER,
        READONLY_ROLE: READONLY_PROVIDER,
    }


def test_saml_post_page_end_to_end(saml_post_page):
    """Page in, roles out: the same path aws.select_assumeable_role takes."""
    from tokendito import okta
    from tokendito import user

    roles = user.extract_arns(okta.extract_saml_response(saml_post_page))
    assert set(roles) == {ADMIN_ROLE, READONLY_ROLE}


def test_get_account_aliases_from_real_page(mocker, saml_post_page, saml_assertion):
    """Account aliases are read from the AWS role-selection page."""
    from tokendito import user

    response = Mock()
    response.text = load("aws_saml_role_selection.html")
    post = mocker.patch.object(HTTP_client, "post", return_value=response)

    assert user.get_account_aliases(saml_assertion, saml_post_page) == {
        "123456789012": "pytest-prod",
        "210987654321": "pytest-dev",
    }
    # The assertion is posted to the decoded form action, not the escaped one.
    assert post.call_args.args[0] == "https://signin.aws.amazon.com/saml"


def test_oauth2_configuration_from_real_metadata(mocker):
    """A real org authorization server document passes validation as-is."""
    from tokendito import okta

    metadata = json.loads(load("oauth_authorization_server.json"))
    response = Mock()
    response.json.return_value = metadata
    mocker.patch.object(HTTP_client, "get", return_value=response)
    config = Config(
        okta={
            "client_id": "0oa0000000000000000",
            "org": "https://example.okta.com",
            "username": "pytest.user@example.com",
        }
    )

    oauth2_config = okta.get_oauth2_configuration(config)

    assert oauth2_config["authorization_endpoint"] == metadata["authorization_endpoint"]
    assert oauth2_config["client_id"] == "0oa0000000000000000"
    assert okta.authorization_code_enabled(oauth2_config) is True
    # tokendito only implements S256; make sure the org still advertises it.
    assert okta.get_pkce_code_challenge_method() in metadata["code_challenge_methods_supported"]
