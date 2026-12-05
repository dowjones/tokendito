# vim: set filetype=python ts=4 sw=4
# -*- coding: utf-8 -*-
"""Handle the AWS workflow operations.

Tasks include:
1. Aws Authentication with SAML
2. Updating the AWS Credentials
3. Updating the AWS Config

"""

import codecs
from datetime import datetime
from datetime import timezone
import logging
import re
import sys
import xml.etree.ElementTree as ElementTree

import requests
from tokendito import okta
from tokendito import user
from tokendito.http_client import HTTP_client

logger = logging.getLogger(__name__)

# Global STS endpoint. This matches botocore's own default when no region is
# configured, but does not resolve to the regional endpoint required by opt-in
# partitions (e.g. China, GovCloud).
STS_ENDPOINT = "https://sts.amazonaws.com/"
STS_API_VERSION = "2011-06-15"

# AWS commercial-partition regions that support STS. There is no API to fetch this
# list without a signed call (or botocore's bundled endpoint data), so it is
# hardcoded here and needs to be refreshed occasionally as AWS adds regions.
AWS_REGIONS = [
    "af-south-1",
    "ap-east-1",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "ap-southeast-5",
    "ap-southeast-7",
    "ca-central-1",
    "ca-west-1",
    "eu-central-1",
    "eu-central-2",
    "eu-north-1",
    "eu-south-1",
    "eu-south-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "il-central-1",
    "me-central-1",
    "me-south-1",
    "mx-central-1",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
]


def get_regions():
    """Get the list of AWS regions that support STS.

    :return: List of available regions.
    """
    return list(AWS_REGIONS)


def _strip_xml_namespace(xml_text):
    """Remove the default xmlns declaration so plain tag names can be used.

    STS responses use a single, uniform default namespace; stripping it keeps
    the parsing code free of ``{http://...}Tag`` boilerplate.
    """
    return re.sub(r' xmlns="[^"]+"', "", xml_text, count=1)


def _parse_iso8601(value):
    """Parse an STS ISO 8601 timestamp into a timezone-aware UTC datetime.

    botocore returned ``Expiration`` as a datetime, and callers such as
    ``user.utc_to_local`` still expect one. ``datetime.fromisoformat`` only accepts a
    trailing ``Z`` from Python 3.11 on, so normalize it to ``+00:00`` first.

    :param value: timestamp string, e.g. ``2026-01-01T00:00:00Z``
    :return: datetime in UTC, or None if value is empty
    """
    if not value:
        return None
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def _parse_assume_role_with_saml_response(xml_text):
    """Parse a successful AssumeRoleWithSAML XML response into a dict.

    :param xml_text: raw XML response body
    :return: dict shaped like botocore's AssumeRoleWithSAML response
    """
    root = ElementTree.fromstring(_strip_xml_namespace(xml_text))
    credentials_el = root.find(".//AssumeRoleWithSAMLResult/Credentials")
    assumed_role_user_el = root.find(".//AssumeRoleWithSAMLResult/AssumedRoleUser")

    return {
        "Credentials": {
            "AccessKeyId": credentials_el.findtext("AccessKeyId"),
            "SecretAccessKey": credentials_el.findtext("SecretAccessKey"),
            "SessionToken": credentials_el.findtext("SessionToken"),
            "Expiration": _parse_iso8601(credentials_el.findtext("Expiration")),
        },
        "AssumedRoleUser": {
            "Arn": assumed_role_user_el.findtext("Arn"),
            "AssumedRoleId": assumed_role_user_el.findtext("AssumedRoleId"),
        },
    }


def _parse_sts_error(xml_text):
    """Extract (code, message) from an STS ErrorResponse XML body.

    :param xml_text: raw XML response body
    :return: tuple of (code, message); both None if the body could not be parsed
    """
    try:
        root = ElementTree.fromstring(_strip_xml_namespace(xml_text))
    except ElementTree.ParseError:
        return None, None
    error_el = root.find(".//Error")
    if error_el is None:
        return None, None
    return error_el.findtext("Code"), error_el.findtext("Message")


def get_output_types():
    """Provide available output types.

    Currently, this cannot be done dynamically.
    :return: List of available output types.
    """
    return ["json", "text", "csv", "yaml", "yaml-stream"]


def authenticate_to_roles(config, urls):
    """Authenticate AWS user with saml.

    :param config: configuration object
    :param urls: list of tuples or tuple, with tiles information
    :return: response text

    """
    url_list = [urls] if isinstance(urls, tuple) else urls
    responses = []
    tile_count = len(url_list)
    plural = "s" if tile_count > 1 else ""

    logger.info(f"Discovering roles in {tile_count} tile{plural}.")
    for url, label in url_list:
        session_url = config.okta["org"] + "/login/sessionCookieRedirect"
        token = HTTP_client.session.cookies.get("sessionToken", None)
        params = {"token": token, "redirectUrl": url}
        response = HTTP_client.get(session_url, params=params)

        saml_response_string = response.text

        saml_xml = okta.extract_saml_response(saml_response_string)
        if not saml_xml:
            state_token = okta.extract_state_token(saml_response_string)
            if state_token:
                logger.info(f"Step-Up authentication required for {url}.")
                if okta.step_up_authenticate(config, state_token):
                    return authenticate_to_roles(config, urls)

                logger.error("Step-Up Authentication required, but not supported.")
            elif "App Access Locked" in saml_response_string:
                logger.error(
                    "Access to this application is not allowed at this time."
                    " Please contact your administrator for details."
                )
            else:
                logger.error("Invalid data detected in SAML response. Aborting.")
            logger.debug(saml_response_string)
            sys.exit(1)
        responses.append((url, saml_response_string, saml_xml, label))

    return responses


def assume_role(role_arn, provider_arn, saml):
    """Return AssumeRoleWithSaml API response.

    :param role_arn: IAM role arn to assume
    :param provider_arn: ARN of saml-provider resource
    :param saml: decoded saml response from okta
    :return: AssumeRoleWithSaml API response

    """
    default_error = "Unable to assume role {}: {}"

    encoded_xml = codecs.encode(saml.encode("utf-8"), "base64")
    assume_role_response = None
    # Attempt to assume a role with the following durations:
    # 12h, 8h, 6h, 4h, 2h, 1h, 30m, 15m
    session_times = [43200, 28800, 21600, 14400, 7200, 3600, 1800, 900, "exit"]
    for duration in session_times:
        if duration == "exit":
            logger.error(
                default_error.format(
                    role_arn,
                    f"IAM role session time is not within set: {session_times[:-1]}",
                )
            )
            sys.exit(2)

        assume_role_response = handle_assume_role(
            role_arn, provider_arn, encoded_xml, duration, default_error
        )
        if "Credentials" in assume_role_response:
            break

    return assume_role_response


def handle_assume_role(role_arn, provider_arn, encoded_xml, duration, default_error):
    """Handle assume role with saml.

    :param role_arn: IAM role arn to assume
    :param provider_arn: ARN of saml-provider resource
    :param saml: decoded saml response from okta
    :return: AssumeRoleWithSaml API responses
    """
    logger.debug(f"Attempting session time [{duration}]")
    params = {
        "Action": "AssumeRoleWithSAML",
        "Version": STS_API_VERSION,
        "RoleArn": role_arn,
        "PrincipalArn": provider_arn,
        "SAMLAssertion": encoded_xml.decode(),
        "DurationSeconds": duration,
    }
    try:
        response = requests.post(STS_ENDPOINT, data=params, timeout=30)
    except requests.RequestException as error:
        logger.error(default_error.format(role_arn, str(error)))
        sys.exit(1)

    if response.status_code == 200:
        return _parse_assume_role_with_saml_response(response.text)

    code, message = _parse_sts_error(response.text)
    if code == "ValidationError":
        logger.debug(f"AssumeRoleWithSaml failed with {code} for duration {duration}")
        return "continue"
    elif code == "AccessDenied":
        errmsg = f"Error assuming intermediate {provider_arn} SAML role"
        logger.error(errmsg)
        sys.exit(2)
    else:
        logger.error(default_error.format(role_arn, message or response.text))
        sys.exit(1)


def assert_credentials(role_response={}):
    """Validate the temporary AWS credentials.

    Rather than making a signed GetCallerIdentity call, this trusts the identity
    AWS already returned in the AssumeRoleWithSAML response itself.

    :param role_response: dictionary with response. It should contain the credentials to AWS.
    :return: Dictionary with identity object

    """
    logger.debug("Validate the temporary AWS credentials")

    try:
        role_response["Credentials"]["AccessKeyId"]
        role_response["Credentials"]["SecretAccessKey"]
        role_response["Credentials"]["SessionToken"]
    except (KeyError, TypeError):
        logger.error("SAML Response did not contain credentials")
        sys.exit(1)

    assumed_role_user = role_response.get("AssumedRoleUser") or {}
    identity = {
        "Arn": assumed_role_user.get("Arn"),
        "UserId": assumed_role_user.get("AssumedRoleId"),
    }
    if not identity["Arn"] or not identity["UserId"]:
        logger.error(
            "There was an error authenticating your keys with AWS: "
            f"missing identity in response: {role_response}"
        )
        sys.exit(1)

    logger.debug(f"Logged on with role ARN: {identity['Arn']}")
    return identity


def select_assumeable_role(tiles):
    """Select the role to perform the AssumeRoleWithSaml.

    :param tiles: tiles metadata, list of tuples
    :return: tuple with AWS AssumeRoleWithSaml response, selected role ARN, and the
             authenticated tile metadata (dict) the role belongs to
    """
    authenticated_tiles = {}
    for url, saml_response, saml, label in tiles:
        roles_and_providers = user.extract_arns(saml)
        if not roles_and_providers:
            logger.warning(f"Skipping {url}, no valid roles or tile is misconfigured")
            continue
        authenticated_tiles[url] = {
            "roles": list(roles_and_providers.keys()),
            "saml": saml,
            "saml_response_string": saml_response,
            "roles_and_providers": roles_and_providers,
            "label": label,
        }

    if not authenticated_tiles:
        logger.error("No roles found. Please check with your Okta admin.")
        sys.exit(1)

    role_arn, _id = user.select_role_arn(authenticated_tiles)

    assume_role_response = assume_role(
        role_arn,
        authenticated_tiles[_id]["roles_and_providers"][role_arn],
        authenticated_tiles[_id]["saml"],
    )

    return (assume_role_response, role_arn, authenticated_tiles[_id])
