# vim: set filetype=python ts=4 sw=4
# -*- coding: utf-8 -*-
"""Unit tests, and local fixtures for the user module."""

from datetime import datetime
import os
import sys

import pytest


@pytest.mark.xfail(
    sys.platform == "win32", reason="Windows does not always handle NULL stdin correctly."
)
def test_tty_assertion(monkeypatch):
    """Test the availability of stdin."""
    import os
    import sys

    from tokendito.user import tty_assertion

    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    # Save for reuse
    old_stdin = sys.stdin
    # Test for NoneType
    with pytest.raises(SystemExit) as err:
        sys.stdin = None
        tty_assertion()
    assert err.value.code == 1

    # Test for null descriptor
    with pytest.raises(SystemExit) as err:
        sys.stdin = open(os.devnull, "w")
        tty_assertion()
    assert err.value.code == 1

    sys.stdin = old_stdin
    # Test for closed descriptor
    with pytest.raises(SystemExit) as err:
        sys.stdin = old_stdin
        # This try/except block is needed for running pytest through en editor
        try:
            os.close(sys.stdin.fileno())
        except io.UnsupportedOperation:
            pass
        tty_assertion()
    assert err.value.code == 1


def test_get_username(mocker):
    """Test whether data sent is the same as data returned."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value="pytest_patched")
    val = user.get_username()

    assert val == "pytest_patched"


def test_get_secret_input(mocker):
    """Test whether data sent is the same as data returned."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.getpass", return_value="pytest_patched")
    val = user.get_secret_input()

    assert val == "pytest_patched"


def test_setup_logging():
    """Test logging setup."""
    import logging

    from tokendito import user

    # test that a default level is set on a bad level
    ret = user.setup_logging({"loglevel": "pytest"})
    assert ret == logging.INFO

    # test that a correct level is set
    ret = user.setup_logging({"loglevel": "debug"})
    assert ret == logging.DEBUG


def test_setup_early_logging(monkeypatch, tmpdir):
    """Test early logging."""
    from argparse import Namespace

    from tokendito import user

    path = tmpdir.mkdir("pytest")
    logfile = f"{path}/pytest_log"
    # test that known values are set correctly
    args = {"user_loglevel": "debug", "user_log_output_file": logfile}
    ret = user.setup_early_logging(Namespace(**args))
    assert "loglevel" in ret
    assert "log_output_file" in ret

    # test that unknown bad values are ignored
    args = {"pytest_bad": "pytest"}
    ret = user.setup_early_logging(Namespace(**args))
    assert "pytest_bad" not in ret

    # test that known values are set correctly, and bad ones ignored
    valid_keys = dict(
        TOKENDITO_USER_LOGLEVEL="debug",
        TOKENDITO_USER_LOG_OUTPUT_FILE=logfile,
    )
    invalid_keys = dict(TOKENDITO_USER_PYTEST_EXPECTED_FAILURE="pytest_expected_failure")

    monkeypatch.setattr(os, "environ", {**valid_keys, **invalid_keys})
    ret = user.setup_early_logging([])
    assert "loglevel" in ret
    assert "log_output_file" in ret
    assert "TOKENDITO_USER_PYTEST_EXPECTED_FAILURE" not in ret


def test_get_interactive_config(mocker):
    """Test if interactive configuration is collected correctly."""
    from tokendito import user

    # test that all values return correctly
    ret = user.get_interactive_config(
        tile="https://pytest/pytest", org="https://pytest", username="pytest"
    )
    assert (
        ret["okta_username"] == "pytest"
        and ret["okta_org"] == "https://pytest"
        and ret["okta_tile"] == "https://pytest/pytest"
    )

    # test that interactive values are handled correctly
    mocker.patch("tokendito.user.get_org", return_value="https://pytest")
    mocker.patch("tokendito.user.get_tile", return_value="https://pytest")
    ret = user.get_interactive_config(tile=None, org=None, username="pytest")
    assert ret["okta_username"] == "pytest" and ret["okta_org"] == "https://pytest"

    # test that a username is collected
    mocker.patch("tokendito.user.get_username", return_value="pytests")
    ret = user.get_interactive_config(
        tile="https://pytest/pytest", org="https://pytest/", username=""
    )
    assert ret["okta_username"] == "pytests"


@pytest.mark.parametrize("value,expected", [("00", 0), ("01", 1), ("5", 5)])
def test_collect_integer(mocker, value, expected):
    """Test whether integers from the user are retrieved."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value=value)
    assert user.collect_integer(10) == expected


@pytest.mark.parametrize(
    "url,expected",
    [
        ("", ""),
        ("https://acme.okta.org", "https://acme.okta.org"),
        ("acme.okta.org", "https://acme.okta.org"),
    ],
)
def test_get_org(mocker, url, expected):
    """Test Org URL."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value=url)
    assert user.get_org() == expected


@pytest.mark.parametrize(
    "url,expected",
    [
        ("", ""),
        (
            "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456?fromHome=true",
            "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456?fromHome=true",
        ),
        (
            "acme.okta.org/home/amazon_aws/0123456789abcdef0123/456?fromHome=true",
            "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456?fromHome=true",
        ),
    ],
)
def test_get_tile(mocker, url, expected):
    """Test get tile URL."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value=url)
    assert user.get_tile() == expected


@pytest.mark.parametrize(
    "test,limit,expected",
    [(0, 10, True), (5, 10, True), (10, 10, False), (-1, 10, False), (1, 0, False)],
)
def test_check_within_range(test, limit, expected):
    """Test whether a given number is in the range 0 >= num < limit."""
    from tokendito import user

    assert user.check_within_range(test, limit) is expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("-1", False),
        ("0", True),
        ("1", True),
        (-1, False),
        (0, True),
        (1, True),
        (3.7, False),
        ("3.7", False),
        ("seven", False),
        ("0xff", False),
        (None, False),
    ],
)
def test_check_integer(value, expected):
    """Test whether the integer testing function works within boundaries."""
    from tokendito import user

    assert user.check_integer(value) is expected


@pytest.mark.parametrize(
    "test,limit,expected", [(1, 10, True), (-1, 10, False), ("pytest", 10, False)]
)
def test_validate_input(test, limit, expected):
    """Check if a given input is within the 0 >= num < limit range."""
    from tokendito import user

    assert user.validate_input(test, limit) is expected


def test_get_input(mocker):
    """Check if provided input is return unmodified."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value="pytest_patched")
    assert user.get_input() == "pytest_patched"


def test_update_ini(tmpdir):
    """Ensure ini files are updated correctly."""
    from tokendito import user

    path = tmpdir.mkdir("pytest")
    ini_file = f"{path}/update_ini"
    profile = "pytest"
    args = {"key_pytest_1": "val_pytest_1", "key_pytest_2": "val_pytest_2"}
    ret = user.update_ini(profile=profile, ini_file=ini_file, **args)
    assert ret.get(profile, "key_pytest_1") == "val_pytest_1"
    assert ret.get(profile, "key_pytest_2") == "val_pytest_2"


def test_set_local_credentials(tmpdir):
    """Test setting credentials."""
    from tokendito import user

    # evaluate that we exit on a bad role
    with pytest.raises(SystemExit) as err:
        user.set_local_credentials(response={}, role="pytest", region="pytest", output="pytest")
    assert err.value.code == 1

    # evaluate that we succeed on a working role
    response = {
        "Credentials": {
            "AccessKeyId": "pytest",
            "SecretAccessKey": "pytest",
            "SessionToken": "pytest",
        }
    }

    path = tmpdir.mkdir("pytest")
    user.config.aws["shared_credentials_file"] = f"{path}/pytest_credentials"
    user.config.aws["config_file"] = f"{path}/pytest_config"
    ret = user.set_local_credentials(response=response, role="default")
    assert ret == "default"


def test_add_sensitive_value_to_be_masked():
    """Test adding some values only adds what is expected."""
    from tokendito import user

    # Reset global mask_items
    user.mask_items = []
    user.add_sensitive_value_to_be_masked("should be added")
    user.add_sensitive_value_to_be_masked("should be added2")
    user.add_sensitive_value_to_be_masked("should be added3", "password")
    user.add_sensitive_value_to_be_masked("should not be added", "public")

    assert "should be added" in user.mask_items
    assert "should be added2" in user.mask_items
    assert "should be added3" in user.mask_items
    assert len(user.mask_items) == 3


def test_logger_mask(caplog):
    """Test that masking data in loggger works as expected."""
    import logging

    from tokendito import user

    secret_dict = {"secret_key": "secret_val"}
    logger = logging.getLogger(__name__)
    logger.addFilter(user.MaskLoggerSecret())
    user.add_sensitive_value_to_be_masked("supersecret")
    user.add_sensitive_value_to_be_masked("another secret", "sessionToken")
    user.add_sensitive_value_to_be_masked(secret_dict["secret_key"])
    with caplog.at_level(logging.DEBUG):
        logger.debug("This should be displayed, but not: supersecret")
        logger.debug("another secret")
        logger.debug(secret_dict)
    assert "supersecret" not in caplog.text
    assert "another secret" not in caplog.text
    assert "secret_val" not in caplog.text
    assert "This should be displayed" in caplog.text


def test_display_selected_role():
    """Test that role is printed correctly."""
    from datetime import timezone

    from tokendito import user

    now = datetime.now()
    utcnow = now.replace(tzinfo=timezone.utc)

    ret = user.display_selected_role("pytest", {"Credentials": {"Expiration": utcnow}})
    assert ret is not None and "pytest" in ret

    with pytest.raises(SystemExit) as err:
        ret = user.display_selected_role("pytest", {"pytest": {}})
    assert err.value.code == 1

    assert ret is not None and "pytest" in ret


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://acme.org/", False),
        ("https://acme.okta.org/app/UserHome", False),
        ("http://login.acme.org/home/amazon_aws/0123456789abcdef0123/456", False),
        ("https://login.acme.org/?abc=def", False),
        ("acme.okta.org", False),
        ("https://acme.okta.org/", True),
    ],
)
def test_validate_org(url, expected):
    """Test whether the Okta Org URL is parsed correctly."""
    from tokendito import user

    assert user.validate_okta_org(input_url=url) is expected


@pytest.mark.parametrize(
    "url,expected",
    [
        ("pytest_deadbeef", False),
        ("http://acme.org/", False),
        ("https://acme.okta.org/app/UserHome", False),
        ("http://login.acme.org/home/amazon_aws/0123456789abcdef0123/456", False),
        ("https://login.acme.org/home/amazon_aws/0123456789abcdef0123/456", True),
        (
            "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456?fromHome=true",
            True,
        ),
    ],
)
def test_validate_tile(url, expected):
    """Test whether the Okta tile URL is parsed correctly."""
    from tokendito import user

    assert user.validate_okta_tile(input_url=url) is expected


def test_utc_to_local():
    """Check if passed utc datestamp becomes local one."""
    from datetime import timezone

    from tokendito import user

    utc = datetime(2024, 1, 15, 12, 30)
    local_time = utc.replace(tzinfo=timezone.utc).astimezone(tz=None)
    local_time = local_time.strftime("%Y-%m-%d %H:%M:%S %Z")

    assert user.utc_to_local(utc) == local_time

    with pytest.raises(SystemExit) as err:
        user.utc_to_local("pytest")
    assert err.value.code == 1


def test_process_environment(monkeypatch):
    """Test whether environment variables are interpreted correctly."""
    from tokendito import user

    valid_keys = dict(
        TOKENDITO_USER_CONFIG_PROFILE="pytest",
        TOKENDITO_OKTA_USERNAME="pytest",
        TOKENDITO_AWS_PROFILE="pytest",
    )
    invalid_keys = dict(TOKENDITO_USER_PYTEST_EXPECTED_FAILURE="pytest_expected_failure")

    monkeypatch.setattr(os, "environ", valid_keys)
    ret = user.process_environment()
    assert (ret.okta["username"] == "pytest") is True

    with pytest.raises(SystemExit) as err:
        monkeypatch.setattr(os, "environ", invalid_keys)
        ret = user.process_environment()
        assert err.value.code == 2


def test_process_arguments():
    """Test whether arguments are set correctly."""
    from argparse import Namespace

    from tokendito import user

    valid_settings = dict(okta_username="pytest", okta_password="%pytest_!&%password^")
    invalid_settings = dict(pytest_expected_failure="pytest_failure")
    args = {**valid_settings, **invalid_settings}
    ret = user.process_arguments(Namespace(**args))

    # Make sure that the arguments we passed are interpreted
    assert ret.okta["username"] == "pytest"
    assert ret.okta["password"] == "%pytest_!&%password^"
    # Make sure that incorrect arguments are not passed down to the Config object.
    assert "pytest" not in ret.__dict__


def test_update_configuration(tmpdir):
    """Test writing and reading to a configuration file."""
    from tokendito import user
    from tokendito.config import Config

    path = tmpdir.mkdir("pytest").join("pytest_tokendito.ini")
    pytest_config = Config(
        okta={
            "username": "pytest",
            "tile": "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456",
            "org": "https://acme.okta.org/",
            "mfa": "pytest",
        },
        user={"config_file": path, "config_profile": "pytest"},
    )

    # Write out a config file via configure() and ensure it's functional
    user.update_configuration(pytest_config)
    ret = user.process_ini_file(path, "pytest")
    assert ret.okta["username"] == "pytest"
    assert ret.okta["tile"] == "https://acme.okta.org/home/amazon_aws/0123456789abcdef0123/456"
    assert ret.okta["org"] == "https://acme.okta.org/"
    assert ret.okta["mfa"] == "pytest"


def test_update_device_token(tmpdir):
    """Test writing and reading device token to a configuration file."""
    from tokendito import user
    from tokendito.config import Config

    path = tmpdir.mkdir("pytest").join("pytest_tokendito.ini")

    device_token = "test-device-token"

    pytest_config = Config(
        okta={"device_token": device_token},
        user={"config_file": path, "config_profile": "pytest"},
    )

    # Write out a config file via configure() and ensure it's functional
    user.update_device_token(pytest_config)
    ret = user.process_ini_file(path, "pytest")
    assert ret.okta["device_token"] == device_token


def test_process_ini_file(tmpdir):
    """Test whether ini config elements are set correctly.

    All this testing is in the same function as they share an ini file.
    """
    from tokendito import user

    valid_settings = dict(
        okta_password="%pytest_!&%password^",
        okta_username="pytest",
    )
    invalid_settings = dict(user_pytest_expected_failure="pytest")

    # Write out a config file and esure it's functional
    path = tmpdir.mkdir("pytest").join("pytest_tokendito.ini")
    user.update_ini("pytest", path, **valid_settings)
    ret = user.process_ini_file(path, "pytest")
    assert ret.okta["username"] == "pytest"
    assert ret.okta["password"] == "%pytest_!&%password^"

    # Ensure we fail if the section is not found
    user.update_ini("pytest", path, **valid_settings)
    with pytest.raises(SystemExit) as err:
        user.process_ini_file(path, "pytest_expected_failure")
    assert err.value.code == 2

    # Ensure we fail if there's a bad element
    user.update_ini("pytest", path, **invalid_settings)
    with pytest.raises(SystemExit) as err:
        user.process_ini_file(path, "pytest")
    assert err.value.code == 1


def test_process_ini_file_user_settings(tmpdir, caplog):
    """Test bare and prefixed [user] ini keys, value conversion, and unknown keys."""
    from tokendito import user

    path = tmpdir.join("pytest_tokendito.ini")
    path.write(
        "[default]\n"
        "loglevel = WARN\n"
        "login_timeout = 5\n"
        "quiet = false\n"
        "user_use_device_token = yes\n"
        "bogus = 1\n"
        "\n"
        "[pytest]\n"
        "aws_profile = pytest_aws\n"
    )

    ret = user.process_ini_file(str(path), "pytest")
    assert ret.user["loglevel"] == "WARN"
    assert ret.user["login_timeout"] == 5
    assert ret.user["quiet"] is False
    assert ret.user["use_device_token"] is True
    assert ret.aws["profile"] == "pytest_aws"
    assert "bogus" in caplog.text


@pytest.mark.parametrize(
    "value, expected",
    [("true", True), ("Yes", True), ("1", True), ("false", False), ("off", False), ("0", False)],
)
def test_convert_value_bool(value, expected):
    """Test boolean conversion of string config values."""
    from tokendito import user

    assert user._convert_value("TOKENDITO_USER_QUIET", value, "quiet") is expected


def test_convert_value_invalid():
    """Test that unconvertible config values are dropped."""
    from tokendito import user

    assert user._convert_value("quiet", "maybe", "quiet") is None
    assert user._convert_value("login_timeout", "soon", "login_timeout") is None
    assert user._convert_value("loglevel", "DEBUG", "loglevel") == "DEBUG"


@pytest.mark.parametrize(
    "factor_type, output",
    [
        ("token", "x"),
        ("token:software:totp", "x"),
        ("push", "y"),
        ("sms", "12345"),
        ("call", "12345"),
        ("webauthn", "test"),
        ("web", "okta"),
        ("u2f", "okta"),
        ("", "Not Presented"),
        ("token:hotp", "okta"),
        ("token:hardware", "x"),
        ("question", "xyz"),
        ("email", "Firstname.Lastname@acme.org"),
        ("bad_data", "Not Presented"),
        (None, "Not Presented"),
    ],
)
def test_mfa_option_info(factor_type, output):
    """Test whether the function returns the correct answer to a specific input."""
    from tokendito.user import mfa_option_info

    mfa_option = {
        "factorType": factor_type,
        "vendorName": "okta",
        "profile": {
            "credentialId": "x",
            "name": "y",
            "phoneNumber": "12345",
            "authenticatorName": "test",
            "question": "xyz",
            "email": "Firstname.Lastname@acme.org",
        },
    }
    assert mfa_option_info(mfa_option) == output


def test_select_preferred_mfa_index(mocker, sample_json_response):
    """Test whether the function returns index entered by user."""
    from tokendito.user import select_preferred_mfa_index

    primary_auth = sample_json_response
    mfa_options = primary_auth["okta_response_mfa"]["_embedded"]["factors"]
    for output in mfa_options:
        mocker.patch("tokendito.user.collect_integer", return_value=output)
        assert select_preferred_mfa_index(mfa_options) == output


@pytest.mark.parametrize(
    "email",
    [
        ("First.Last@acme.org"),
    ],
)
def test_select_preferred_mfa_index_output(email, capsys, mocker, sample_json_response):
    """Test whether the function gives correct output."""
    from tokendito.config import config
    from tokendito.user import select_preferred_mfa_index

    # For this test, ensure that quiet is never true
    config.user["quiet"] = False
    primary_auth = sample_json_response
    mfa_options = primary_auth["okta_response_mfa"]["_embedded"]["factors"]

    correct_output = (
        "\nSelect your preferred MFA method and press Enter:\n"
        "[0]  OKTA    push                Redmi 6 Pro         Id: opfrar9yi4bKJNH2WEW\n"
        f"[1]  GOOGLE  token:software:totp {email} Id: FfdskljfdsS1ljUT0r8\n"
        f"[2]  OKTA    token:software:totp {email} Id: fdsfsd6ewREr8\n"
        f"[3]  GOOGLE  pytest_dupe         Not Presented       Id: fdsfsd6ewREr0\n"
        f"[4]  OKTA    pytest_dupe         Not Presented       Id: fdsfsd6ewREr1\n"
    )

    mocker.patch("tokendito.user.collect_integer", return_value=1)
    select_preferred_mfa_index(mfa_options)
    captured = capsys.readouterr()
    assert captured.out == correct_output


@pytest.mark.parametrize(
    "selected_role",
    [
        "arn:aws:iam::123456789012:role/pytest_role_1",
        "arn:aws:iam::124356789012:role/pytest_role_2",
    ],
)
def test_correct_role_selection(mocker, selected_role):
    """Test which role does the user has chosen."""
    from tokendito.user import select_role_arn

    role_arns = [
        "arn:aws:iam::123456789012:role/pytest",
        "arn:aws:iam::124356789012:role/pytest",
    ]

    authenticated_tiles = {"url": {"roles": role_arns}}

    mocker.patch("tokendito.user.prompt_role_choices", return_value=selected_role)
    assert select_role_arn(authenticated_tiles) == selected_role


def test_repeated_line_select_role_arn():
    """Ensure that duplicate roles trigger an error."""
    from tokendito.config import config
    from tokendito.user import select_role_arn

    config.aws["profile"] = "pytest"

    role_arns = [
        "arn:aws:iam::123456789012:role/pytest",
        "arn:aws:iam::123456789012:role/pytest",
    ]

    authenticated_tiles = {"url": {"roles": role_arns}}

    with pytest.raises(SystemExit) as error:
        assert select_role_arn(authenticated_tiles) == error


def test_incorrect_role_arn():
    """Ensure that incorrectly selected options trigger an error."""
    from tokendito.config import config
    from tokendito.user import select_role_arn

    config.aws["profile"] = "pytest_failure"
    config.aws["role_arn"] = "pytest_failure"

    role_arns = [
        "arn:aws:iam::123456789012:role/pytest",
        "arn:aws:iam::124356789012:role/pytest",
    ]

    authenticated_tiles = {"url": {"roles": role_arns}}

    with pytest.raises(SystemExit) as error:
        assert select_role_arn(authenticated_tiles) == error


def test_loglevel_collected_from_env(monkeypatch):
    """Ensure that the loglevel collected from env vars."""
    from argparse import Namespace
    import logging

    from tokendito import user

    args = {
        "okta_username": "pytest_arg",
        "okta_tile": "https://acme.okta.org/_arg",
        "version": None,
        "configure": False,
        "user_config_file": None,
        "user_config_profile": None,
    }

    monkeypatch.setenv("TOKENDITO_USER_LOGLEVEL", "DEBUG")
    monkeypatch.setattr(user, "parse_cli_args", lambda *x: Namespace(**args))
    ret = user.setup_early_logging(args)["loglevel"]
    val = logging.getLevelName(ret)

    assert val == logging.DEBUG


def test_create_directory(tmpdir):
    """Test dir creation."""
    from tokendito import user

    path = tmpdir.mkdir("pytest")
    testdir = f"{path}/pytest/deepdir"

    ret = user.create_directory(testdir)
    assert ret is None

    with pytest.raises(SystemExit) as err:
        user.create_directory(__file__)
        assert err.value.code == 1


def test_get_submodules_names(mocker):
    """Test whether submodules are retrieves correctly."""
    from tokendito import user

    ret = user.get_submodule_names()
    assert "__main__" in ret


def test_process_interactive_input(mocker):
    """Test interactive input processor."""
    from tokendito import user
    from tokendito.config import Config

    # Check that a good object retrieves an interactive password
    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.getpass", return_value="%pytest_!&%password^")

    pytest_config = Config()
    pytest_config.okta["tile"] = "https://pytest/tile"
    pytest_config.okta["org"] = "https://pytest/"
    pytest_config.okta["username"] = "pytest"
    ret = user.process_interactive_input(pytest_config)
    pytest_config.update(ret)
    assert pytest_config.okta["password"] == "%pytest_!&%password^"

    # Check that quiet mode does not retrieve a username
    pytest_config.user["quiet"] = True
    pytest_config.okta["username"] = ""
    ret = user.process_interactive_input(pytest_config)
    assert ret is None

    # Check that a bad object raises an exception
    with pytest.raises(AttributeError) as error:
        assert user.process_interactive_input({"pytest": "pytest"}) == error


@pytest.mark.parametrize(
    "default,submit,expected",
    [
        ("", "", ""),
        ("", "different_name", "different_name"),
        ("role_name", "", "role_name"),
        ("role_name", "different_name", "different_name"),
        ("role_name", "role_name", "role_name"),
    ],
)
def test_get_interactive_profile_name(mocker, default, submit, expected):
    """Test getting the AWS profile name form user input."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value=submit)
    assert user.get_interactive_profile_name(default) == expected


def test_get_interactive_profile_name_invalid_input(mocker, monkeypatch):
    """Test reprompting the AWS profile name form user on invalid input."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    # provided inputs
    inputs = iter(["_this_is_invalid", "str with space", "1StartsWithNum", "valid"])

    # using lambda statement for mocking
    monkeypatch.setattr("builtins.input", lambda name: next(inputs))

    assert user.get_interactive_profile_name("role_name") == "valid"


@pytest.mark.parametrize(
    "value,submit,expected",
    [
        ("pytest", None, "pytest"),
        ("pytest", "deadbeef", "pytest"),
        ("pytest", 0xDEADBEEF, "pytest"),
        (None, "user_input", "user_input"),
    ],
)
def test_set_role_name(value, submit, mocker, expected):
    """Test setting the AWS Role (profile) name."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config(aws=dict(profile=value))

    mocker.patch("tokendito.user.get_interactive_profile_name", return_value=submit)

    ret = user.set_profile_name(pytest_config, "arn:aws:iam::000000000000:role/role_name")
    assert ret.aws["profile"] == expected


@pytest.mark.parametrize(
    "config,expected",
    [
        (
            {"okta": {"username": "", "password": "", "org": None, "tile": None}},
            [
                "Username not set",
                "Password not set",
                "Either Okta Org or tile URL must be defined",
            ],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": None,
                }
            },
            [],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": "https://badurl_pytest.org",
                }
            },
            [
                "Tile URL https://badurl_pytest.org is not valid",
                "Org URL https://acme.okta.org and Tile URL "
                "https://badurl_pytest.org must be in the same domain",
            ],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": "https://acme.okta.org/home/amazon_aws/"
                    "0123456789abcdef0123/456?fromHome=true",
                }
            },
            [],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.com/",
                    "tile": "https://acme.okta.org/home/amazon_aws/"
                    "0123456789abcdef0123/456?fromHome=true",
                }
            },
            [
                "Org URL https://acme.okta.com/ and Tile URL "
                "https://acme.okta.org/home/amazon_aws/"
                "0123456789abcdef0123/456?fromHome=true must be in the same domain"
            ],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "pytest_deadbeef",
                    "tile": None,
                }
            },
            ["Org URL pytest_deadbeef is not valid"],
        ),
        (
            {
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": None,
                },
                "user": {"quiet": False},
            },
            [],
        ),
        (
            {
                "user": {"quiet": True},
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": None,
                    "mfa": "push",
                    "mfa_response": None,
                },
                "aws": {
                    "role_arn": None,
                },
            },
            ["AWS role ARN not set"],
        ),
        (
            {
                "user": {"quiet": True},
                "okta": {
                    "username": "pytest",
                    "password": "pytest",
                    "org": "https://acme.okta.org",
                    "tile": None,
                    "mfa": None,
                    "mfa_response": None,
                },
                "aws": {
                    "role_arn": "arn:aws:iam::123456789000:role/test-role",
                },
            },
            ["MFA Method not set", "MFA Response not set"],
        ),
    ],
)
def test_validate_configuration(config, expected):
    """Test configuration validator."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config(**config)
    assert user.validate_configuration(pytest_config) == expected


def test_sanitize_config_values():
    """Test configuration sanitizer method."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config(
        aws=dict(output="pytest", region="pytest"),
        okta=dict(tile="https://pytest_org", org="https://pytest_bar/"),
    )
    ret = user.sanitize_config_values(pytest_config)
    assert ret.aws["region"] == pytest_config.get_defaults()["aws"]["region"]
    assert ret.aws["output"] == pytest_config.get_defaults()["aws"]["output"]
    assert ret.okta["tile"].startswith(ret.okta["org"])


@pytest.mark.parametrize(
    "saml, expected",
    [
        ("pytest", {}),
        ("pytest,pytest", {}),
        (
            'xsi:type="xs:string">arn:aws:iam::000000000000:saml/name,'
            "arn:aws:iam::000000000000:role/name</saml2:AttributeValue>",
            {"arn:aws:iam::000000000000:role/name": "arn:aws:iam::000000000000:saml/name"},
        ),
    ],
)
def test_extract_arns(saml, expected):
    """Test extracting Provider/Role ARN pairs from a SAML document."""
    from tokendito import user

    assert user.extract_arns(saml) == expected


def test_get_input_with_timeout_no_timeout(mocker):
    """Test get_input_with_timeout with timeout=0 falls back to regular input."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value="  hello  ")
    result = user.get_input_with_timeout(prompt="test: ", timeout=0)
    assert result == "hello"


def test_get_input_with_timeout_negative(mocker):
    """Test get_input_with_timeout with negative timeout falls back to regular input."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.input", return_value="world")
    result = user.get_input_with_timeout(prompt="test: ", timeout=-5)
    assert result == "world"


def test_get_input_with_timeout_dispatches_unix(mocker):
    """Test that get_input_with_timeout dispatches to unix impl on non-Windows."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("platform.system", return_value="Linux")
    mock_unix = mocker.patch("tokendito.user._get_input_timeout_unix", return_value="unix_input")
    result = user.get_input_with_timeout(prompt="test: ", timeout=10)
    mock_unix.assert_called_once_with("test: ", 10)
    assert result == "unix_input"


def test_get_input_with_timeout_dispatches_windows(mocker):
    """Test that get_input_with_timeout dispatches to windows impl on Windows."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("platform.system", return_value="Windows")
    mock_win = mocker.patch("tokendito.user._get_input_timeout_windows", return_value="win_input")
    result = user.get_input_with_timeout(prompt="test: ", timeout=10)
    mock_win.assert_called_once_with("test: ", 10)
    assert result == "win_input"


def test_get_username_with_timeout(mocker):
    """Test get_username uses get_input_with_timeout and respects login_timeout."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 30

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mock_timeout_input = mocker.patch(
        "tokendito.user.get_input_with_timeout", return_value="jane@acme.com"
    )
    result = user.get_username()
    mock_timeout_input.assert_called_once_with(prompt=mocker.ANY, timeout=30)
    assert result == "jane@acme.com"

    config.user["login_timeout"] = original_timeout


def test_get_username_timeout_exits(mocker):
    """Test get_username exits when timeout occurs and login_timeout > 0."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 5

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("tokendito.user.get_input_with_timeout", return_value=None)
    mocker.patch("sys.stderr")

    with pytest.raises(SystemExit) as err:
        user.get_username()
    assert err.value.code == 1

    config.user["login_timeout"] = original_timeout


def test_get_username_no_timeout_retries(mocker):
    """Test get_username retries on None when login_timeout is 0."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 0

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    # Return None first (would be a retry), then a valid username
    mock_input = mocker.patch(
        "tokendito.user.get_input_with_timeout", side_effect=[None, "user@acme.com"]
    )
    result = user.get_username()
    assert result == "user@acme.com"
    assert mock_input.call_count == 2

    config.user["login_timeout"] = original_timeout


def test_get_secret_input_no_timeout(mocker):
    """Test get_secret_input uses getpass when login_timeout is 0."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 0

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mock_getpass = mocker.patch("tokendito.user.getpass", return_value="secret123")
    result = user.get_secret_input("Enter password: ")
    mock_getpass.assert_called_once_with("Enter password: ")
    assert result == "secret123"

    config.user["login_timeout"] = original_timeout


def test_get_secret_input_with_timeout_delegates(mocker):
    """Test get_secret_input delegates to get_secret_input_with_timeout when timeout > 0."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 15

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mock_secret_timeout = mocker.patch(
        "tokendito.user.get_secret_input_with_timeout", return_value="topsecret"
    )
    result = user.get_secret_input("Password: ")
    mock_secret_timeout.assert_called_once_with("Password: ", 15)
    assert result == "topsecret"

    config.user["login_timeout"] = original_timeout


def test_get_secret_input_default_message(mocker):
    """Test get_secret_input uses default 'Password: ' message when None."""
    from tokendito import user
    from tokendito.config import config

    original_timeout = config.user.get("login_timeout", 0)
    config.user["login_timeout"] = 0

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mock_getpass = mocker.patch("tokendito.user.getpass", return_value="pass")
    user.get_secret_input(None)
    mock_getpass.assert_called_once_with("Password: ")

    config.user["login_timeout"] = original_timeout


def test_get_secret_input_with_timeout_dispatches_unix(mocker):
    """Test get_secret_input_with_timeout dispatches to unix impl."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("platform.system", return_value="Linux")
    mock_unix = mocker.patch("tokendito.user._get_secret_input_timeout_unix", return_value="secret")
    result = user.get_secret_input_with_timeout("Password: ", 10)
    mock_unix.assert_called_once_with("Password: ", 10)
    assert result == "secret"


def test_get_secret_input_with_timeout_dispatches_windows(mocker):
    """Test get_secret_input_with_timeout dispatches to windows impl."""
    from tokendito import user

    mocker.patch("tokendito.user.tty_assertion", return_value=True)
    mocker.patch("platform.system", return_value="Windows")
    mock_win = mocker.patch(
        "tokendito.user._get_secret_input_timeout_windows", return_value="secret"
    )
    result = user.get_secret_input_with_timeout("Password: ", 10)
    mock_win.assert_called_once_with("Password: ", 10)
    assert result == "secret"


def test_unix_read_password_char_newline(mocker):
    """Test _unix_read_password_char returns None on newline."""
    import io

    from tokendito import user

    mocker.patch("sys.stdin", new=io.StringIO("\n"))
    assert user._unix_read_password_char() is None


def test_unix_read_password_char_carriage_return(mocker):
    """Test _unix_read_password_char returns None on carriage return."""
    import io

    from tokendito import user

    mocker.patch("sys.stdin", new=io.StringIO("\r"))
    assert user._unix_read_password_char() is None


def test_unix_read_password_char_ctrl_c(mocker):
    """Test _unix_read_password_char raises KeyboardInterrupt on Ctrl+C."""
    import io

    from tokendito import user

    mocker.patch("sys.stdin", new=io.StringIO("\x03"))
    with pytest.raises(KeyboardInterrupt):
        user._unix_read_password_char()


def test_unix_read_password_char_backspace(mocker):
    """Test _unix_read_password_char returns backspace marker."""
    import io

    from tokendito import user

    mocker.patch("sys.stdin", new=io.StringIO("\x7f"))
    assert user._unix_read_password_char() == "\b"

    mocker.patch("sys.stdin", new=io.StringIO("\x08"))
    assert user._unix_read_password_char() == "\b"


def test_unix_read_password_char_regular(mocker):
    """Test _unix_read_password_char returns regular characters."""
    import io

    from tokendito import user

    mocker.patch("sys.stdin", new=io.StringIO("a"))
    assert user._unix_read_password_char() == "a"


def test_login_timeout_cli_arg():
    """Test that --login-timeout CLI argument is parsed correctly."""
    from tokendito import user

    # Unset, so it does not override the ini file or environment
    args = user.parse_cli_args([])
    assert args.user_login_timeout is None

    # Custom value
    args = user.parse_cli_args(["--login-timeout", "30"])
    assert args.user_login_timeout == 30

    # Zero explicitly
    args = user.parse_cli_args(["--login-timeout", "0"])
    assert args.user_login_timeout == 0


def test_login_timeout_config_default():
    """Test that login_timeout default in Config is 0."""
    from tokendito.config import Config

    cfg = Config()
    assert cfg.user["login_timeout"] == 0


def test_login_timeout_config_custom():
    """Test that login_timeout can be set via Config."""
    from tokendito.config import Config

    cfg = Config(user={"login_timeout": 45})
    assert cfg.user["login_timeout"] == 45


def test_single_profile(mocker):
    """Test single profile support."""
    from tokendito import user

    patched = mocker.patch("tokendito.user.process_args", return_value=None)

    args = [
        "--profile",
        "profile-1",
    ]
    user.cmd_interface(args)

    assert patched.call_count == 1

    assert patched.call_args_list[0].args[0].multi_profiles is None

    # skip_auth parameter should only be called with False
    assert patched.call_args_list[0].args[1] is False


def test_multiple_profiles(mocker):
    """Test multiple profiles support."""
    from tokendito import user

    patched = mocker.patch("tokendito.user.process_args", return_value=None)

    profile_1 = "profile-1"
    profile_2 = "profile-2"
    profile_3 = "profile-3"

    args = [
        "--multi-profiles",
        profile_1,
        "--multi-profiles",
        profile_2,
        "--multi-profiles",
        profile_3,
    ]
    user.cmd_interface(args)

    assert patched.call_count == 3

    # skip_auth parameter should only be called with False the first time
    assert patched.call_args_list[0].args[1] is False
    assert patched.call_args_list[1].args[1] is True
    assert patched.call_args_list[2].args[1] is True


def test_configure_list_arg_parsing():
    """Test that --configure list is parsed correctly."""
    from tokendito import user

    # No --configure
    args = user.parse_cli_args([])
    assert args.configure is False

    # --configure (no subcommand, backward compat)
    args = user.parse_cli_args(["--configure"])
    assert args.configure is True

    # --configure list
    args = user.parse_cli_args(["--configure", "list"])
    assert args.configure == "list"


def test_configure_list_invalid_option(mocker):
    """Test that --configure with invalid option exits with error."""
    from tokendito import user

    mocker.patch("tokendito.user.logger")
    args = user.parse_cli_args(["--configure", "invalid"])
    with pytest.raises(SystemExit) as exc_info:
        user._handle_configure_subcommand(args)
    assert exc_info.value.code == 1


def test_get_value_source_env_var():
    """Test _get_value_source returns env-var when set in environment config."""
    from tokendito.config import Config
    from tokendito.user import _get_value_source

    config_env = Config(okta={"username": "testuser"})
    source, location = _get_value_source("okta", "username", None, config_env, "/path/to/ini")
    assert source == "env-var"
    assert location == "TOKENDITO_OKTA_USERNAME"


def test_get_value_source_ini_file():
    """Test _get_value_source returns ini-file when set in INI config."""
    from tokendito.config import Config
    from tokendito.user import _get_value_source

    config_ini = Config(okta={"org": "https://acme.okta.com"})
    source, location = _get_value_source("okta", "org", config_ini, None, "/path/to/tokendito.ini")
    assert source == "ini-file"
    assert location == "/path/to/tokendito.ini"


def test_get_value_source_default():
    """Test _get_value_source returns default when not set anywhere."""
    from tokendito.user import _get_value_source

    source, location = _get_value_source("aws", "region", None, None, "/path/to/ini")
    assert source == "default"
    assert location == ""


def test_get_value_source_env_overrides_ini():
    """Test that env-var takes priority over ini-file."""
    from tokendito.config import Config
    from tokendito.user import _get_value_source

    config_ini = Config(okta={"username": "ini-user"})
    config_env = Config(okta={"username": "env-user"})
    source, location = _get_value_source("okta", "username", config_ini, config_env, "/path/to/ini")
    assert source == "env-var"
    assert location == "TOKENDITO_OKTA_USERNAME"


@pytest.mark.parametrize(
    "cli, env, expected",
    [
        (["--profile", "cli-profile"], "env-profile", "cli-profile"),
        (["--profile", "default"], "env-profile", "default"),
        ([], "env-profile", "env-profile"),
        ([], None, "default"),
    ],
)
def test_parse_cli_args_profile_precedence(monkeypatch, cli, env, expected):
    """Test that the profile is resolved as CLI, then environment, then default."""
    from tokendito import user

    monkeypatch.delenv("TOKENDITO_USER_CONFIG_PROFILE", raising=False)
    if env:
        monkeypatch.setenv("TOKENDITO_USER_CONFIG_PROFILE", env)
    assert user.parse_cli_args(cli).user_config_profile == expected


def test_parse_cli_args_config_file_from_env(monkeypatch):
    """Test that TOKENDITO_USER_CONFIG_FILE is used when --config-file is not given."""
    from tokendito import user
    from tokendito.config import config

    monkeypatch.setenv("TOKENDITO_USER_CONFIG_FILE", "/env/tokendito.ini")
    assert user.parse_cli_args([]).user_config_file == "/env/tokendito.ini"
    assert user.parse_cli_args(["--config-file", "/cli.ini"]).user_config_file == "/cli.ini"

    monkeypatch.delenv("TOKENDITO_USER_CONFIG_FILE")
    assert user.parse_cli_args([]).user_config_file == config.get_defaults()["user"]["config_file"]


def test_unset_cli_flags_do_not_override_env(monkeypatch):
    """Test that unset --quiet, --use-device-token and --login-timeout do not override env."""
    from tokendito import user
    from tokendito.config import Config

    monkeypatch.setenv("TOKENDITO_USER_QUIET", "true")
    monkeypatch.setenv("TOKENDITO_USER_USE_DEVICE_TOKEN", "true")
    monkeypatch.setenv("TOKENDITO_USER_LOGIN_TIMEOUT", "30")

    merged = Config()
    merged.update(user.process_environment())
    merged.update(user.process_arguments(user.parse_cli_args([])))
    assert merged.user["quiet"] is True
    assert merged.user["use_device_token"] is True
    assert merged.user["login_timeout"] == 30

    merged.update(user.process_arguments(user.parse_cli_args(["--login-timeout", "5"])))
    assert merged.user["login_timeout"] == 5


def test_format_value_masks_password():
    """Test that sensitive keys are masked."""
    from tokendito.user import _format_value

    assert _format_value("password", "secret123", {"password"}) == "****"
    assert _format_value("device_token", "tok123", {"device_token"}) == "****"


def test_format_value_not_set():
    """Test display of empty/None values."""
    from tokendito.user import _format_value

    assert _format_value("username", "", set()) == "<not set>"
    assert _format_value("tile", None, set()) == "<not set>"
    assert _format_value("mask_items", [], set()) == "<not set>"


def test_format_value_boolean():
    """Test boolean display."""
    from tokendito.user import _format_value

    assert _format_value("quiet", False, set()) == "false"
    assert _format_value("use_device_token", True, set()) == "true"


def test_format_value_normal():
    """Test normal value display."""
    from tokendito.user import _format_value

    assert _format_value("region", "us-east-1", set()) == "us-east-1"
    assert _format_value("login_timeout", 0, set()) == "0"


def test_configure_list_output(capsys, mocker, tmpdir):
    """Test configure_list produces formatted table output."""
    import argparse

    from tokendito import user

    mocker.patch("tokendito.user._safe_load_ini", return_value=None)
    mocker.patch("tokendito.user.process_environment", return_value=None)

    args = argparse.Namespace(
        user_config_file=str(tmpdir.join("tokendito.ini")),
        user_config_profile="default",
    )

    user.configure_list(args)

    captured = capsys.readouterr()
    assert "Name" in captured.out
    assert "Value" in captured.out
    assert "Source" in captured.out
    assert "Location" in captured.out
    assert "[user]" in captured.out
    assert "[aws]" in captured.out
    assert "[okta]" in captured.out
    assert "default" in captured.out


def test_configure_list_with_ini(capsys, mocker, tmpdir):
    """Test configure_list shows ini-file source for INI values."""
    import argparse

    from tokendito.config import Config
    from tokendito import user

    ini_path = str(tmpdir.join("tokendito.ini"))
    ini_config = Config(okta={"org": "https://acme.okta.com"})
    mocker.patch("tokendito.user._safe_load_ini", return_value=ini_config)
    mocker.patch("tokendito.user.process_environment", return_value=None)

    args = argparse.Namespace(
        user_config_file=ini_path,
        user_config_profile="default",
    )

    user.configure_list(args)

    captured = capsys.readouterr()
    assert "ini-file" in captured.out
    assert ini_path in captured.out
    assert "https://acme.okta.com" in captured.out


def test_configure_list_with_env(capsys, mocker, tmpdir):
    """Test configure_list shows env-var source for env values."""
    import argparse

    from tokendito.config import Config
    from tokendito import user

    env_config = Config(okta={"username": "envuser@example.com"})
    mocker.patch("tokendito.user._safe_load_ini", return_value=None)
    mocker.patch("tokendito.user.process_environment", return_value=env_config)

    args = argparse.Namespace(
        user_config_file=str(tmpdir.join("tokendito.ini")),
        user_config_profile="default",
    )

    user.configure_list(args)

    captured = capsys.readouterr()
    assert "env-var" in captured.out
    assert "TOKENDITO_OKTA_USERNAME" in captured.out
    assert "envuser@example.com" in captured.out


def test_configure_list_masks_password(capsys, mocker, tmpdir):
    """Test configure_list masks sensitive values."""
    import argparse

    from tokendito.config import Config
    from tokendito import user

    env_config = Config(okta={"password": "supersecret"})
    mocker.patch("tokendito.user._safe_load_ini", return_value=None)
    mocker.patch("tokendito.user.process_environment", return_value=env_config)

    args = argparse.Namespace(
        user_config_file=str(tmpdir.join("tokendito.ini")),
        user_config_profile="default",
    )

    user.configure_list(args)

    captured = capsys.readouterr()
    assert "supersecret" not in captured.out
    assert "****" in captured.out


def test_configure_list_process_options_dispatch(mocker):
    """Test that process_options dispatches to configure_list."""
    from tokendito import user

    mock_list = mocker.patch("tokendito.user.configure_list")
    args = user.parse_cli_args(["--configure", "list"])

    with pytest.raises(SystemExit):
        user._handle_configure_subcommand(args)

    # configure_list was called before sys.exit
    mock_list.assert_called_once_with(args)


ROLE_ARN = "arn:aws:iam::123456789012:role/Admin"


def _tile(aliases=None, cached=True):
    tile = {"saml": "saml", "saml_response_string": "saml_response"}
    if cached:
        tile["aliases"] = aliases
    return tile


def test_profile_suggestion_default():
    """Test the default profile suggestion style is the role name."""
    from tokendito.config import Config

    assert Config().aws["profile_suggestion"] == "role"


@pytest.mark.parametrize(
    "value,expected",
    [("role", "role"), ("account_role", "account_role"), ("ACCOUNT_ROLE", "account_role")],
)
def test_profile_suggestion_cli_arg(value, expected):
    """Test --aws-profile-suggestion parses valid values case-insensitively."""
    from tokendito import user

    args = user.parse_cli_args(["--aws-profile-suggestion", value])
    assert args.aws_profile_suggestion == expected
    assert user.process_arguments(args).aws["profile_suggestion"] == expected


def test_profile_suggestion_cli_arg_invalid():
    """Test --aws-profile-suggestion rejects unknown values."""
    from tokendito import user

    with pytest.raises(SystemExit):
        user.parse_cli_args(["--aws-profile-suggestion", "bogus"])


def test_profile_suggestion_unset_cli_arg():
    """Test an unset --aws-profile-suggestion does not override other sources."""
    from tokendito import user

    args = user.parse_cli_args([])
    assert args.aws_profile_suggestion is None
    res = user.process_arguments(args)
    assert res is None or "profile_suggestion" not in res.aws


def test_profile_suggestion_env(monkeypatch):
    """Test TOKENDITO_AWS_PROFILE_SUGGESTION reaches the aws config section."""
    from tokendito import user

    monkeypatch.setenv("TOKENDITO_AWS_PROFILE_SUGGESTION", "account_role")
    assert user.process_environment().aws["profile_suggestion"] == "account_role"


def test_profile_suggestion_ini(tmpdir):
    """Test aws_profile_suggestion in the ini file reaches the aws config section."""
    from tokendito import user

    path = tmpdir.mkdir("pytest").join("pytest_tokendito.ini")
    path.write("[default]\naws_profile_suggestion = account_role\n")
    ret = user.process_ini_file(path, "default")
    assert ret.aws["profile_suggestion"] == "account_role"


@pytest.mark.parametrize(
    "value,expected",
    [("ACCOUNT_ROLE", "account_role"), ("bogus", "role"), ("role", "role")],
)
def test_sanitize_profile_suggestion(value, expected, caplog):
    """Test sanitize_config_values normalizes or resets the profile suggestion."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config()
    pytest_config.aws["profile_suggestion"] = value
    ret = user.sanitize_config_values(pytest_config)
    assert ret.aws["profile_suggestion"] == expected
    assert ("not valid" in caplog.text) == (value == "bogus")


@pytest.mark.parametrize(
    "style,tile,expected",
    [
        ("role", None, "Admin"),
        ("role", _tile({"123456789012": "prod"}), "Admin"),
        ("account_role", _tile({"123456789012": "prod"}), "prod_Admin"),
        ("account_role", _tile(None), "123456789012_Admin"),
        ("account_role", _tile({"999999999999": "other"}), "123456789012_Admin"),
        ("account_role", None, "Admin"),
    ],
)
def test_suggest_profile_name(style, tile, expected):
    """Test profile name suggestions for each style."""
    from tokendito import user

    assert user.suggest_profile_name(ROLE_ARN, tile, style) == expected


def test_get_account_name_uses_cached_aliases(mocker):
    """Test aliases already fetched for the tile are reused."""
    from tokendito import user

    fetch = mocker.patch("tokendito.user.get_account_aliases")
    assert user.get_account_name(_tile({"123456789012": "prod"}), ROLE_ARN) == "prod"
    fetch.assert_not_called()


def test_get_account_name_fetches_once(mocker):
    """Test aliases are fetched and cached when not already on the tile."""
    from tokendito import user

    fetch = mocker.patch(
        "tokendito.user.get_account_aliases", return_value={"123456789012": "prod"}
    )
    tile = _tile(cached=False)
    assert user.get_account_name(tile, ROLE_ARN) == "prod"
    assert user.get_account_name(tile, ROLE_ARN) == "prod"
    fetch.assert_called_once_with("saml", "saml_response")


def test_set_profile_name_account_role(mocker):
    """Test set_profile_name offers <account>_<role> when configured."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config()
    pytest_config.aws["profile_suggestion"] = "account_role"
    prompt = mocker.patch("tokendito.user.get_interactive_profile_name", side_effect=lambda d: d)
    ret = user.set_profile_name(pytest_config, ROLE_ARN, _tile({"123456789012": "prod"}))
    prompt.assert_called_once_with("prod_Admin")
    assert ret.aws["profile"] == "prod_Admin"


def test_set_profile_name_skips_suggestion_when_profile_set(mocker):
    """Test no suggestion (and no alias lookup) happens when a profile is set."""
    from tokendito import user
    from tokendito.config import Config

    pytest_config = Config()
    pytest_config.aws["profile"] = "mine"
    pytest_config.aws["profile_suggestion"] = "account_role"
    fetch = mocker.patch("tokendito.user.get_account_aliases")
    prompt = mocker.patch("tokendito.user.get_interactive_profile_name")
    ret = user.set_profile_name(pytest_config, ROLE_ARN, _tile(cached=False))
    assert ret.aws["profile"] == "mine"
    fetch.assert_not_called()
    prompt.assert_not_called()


def _tabs_response(link_urls):
    """Build an Okta home/tabs payload containing the given tile link URLs."""
    items = [
        {"_embedded": {"resource": {"linkUrl": link, "label": f"label-{idx}"}}}
        for idx, link in enumerate(link_urls)
    ]
    return [{"_embedded": {"items": items}}]


def test_discover_tiles_single(mocker):
    """Test that a single AWS tile is returned as a (url, label) tuple."""
    from tokendito import user

    response = mocker.Mock()
    response.json.return_value = _tabs_response(
        ["https://acme.okta.com/home/amazon_aws/0oa1/272", "https://acme.okta.com/home/other"]
    )
    mocker.patch("tokendito.user.HTTP_client.get", return_value=response)

    ret = user.discover_tiles("https://acme.okta.com")
    assert ret == ("https://acme.okta.com/home/amazon_aws/0oa1/272", "label-0")


def test_discover_tiles_multiple(mocker):
    """Test that multiple AWS tiles are returned as a set of (url, label) tuples."""
    from tokendito import user

    links = ["https://acme.okta.com/home/amazon_aws/a", "https://acme.okta.com/home/amazon_aws/b"]
    response = mocker.Mock()
    response.json.return_value = _tabs_response(links)
    mocker.patch("tokendito.user.HTTP_client.get", return_value=response)

    ret = user.discover_tiles("https://acme.okta.com")
    assert ret == {(links[0], "label-0"), (links[1], "label-1")}


def test_discover_tiles_none(mocker):
    """Test that discovery exits when no AWS tile is found."""
    from tokendito import user

    response = mocker.Mock()
    response.json.return_value = _tabs_response(["https://acme.okta.com/home/other"])
    mocker.patch("tokendito.user.HTTP_client.get", return_value=response)

    with pytest.raises(SystemExit) as err:
        user.discover_tiles("https://acme.okta.com")
    assert err.value.code == 2


@pytest.fixture
def process_args_mocks(mocker):
    """Patch collaborators of process_args, and provide a fresh config."""
    from tokendito.config import Config

    pytest_config = Config()
    pytest_config.okta["org"] = "https://acme.okta.com/"
    pytest_config.aws["profile"] = "pytest"
    mocker.patch("tokendito.user.config", pytest_config)

    role_response = {"Credentials": {}}
    mocks = {
        "config": pytest_config,
        "role_response": role_response,
        "process_options": mocker.patch("tokendito.user.process_options"),
        "setup_logging": mocker.patch("tokendito.user.setup_logging"),
        "validate": mocker.patch("tokendito.user.validate_configuration", return_value=[]),
        "access_control": mocker.patch("tokendito.user.okta.access_control"),
        "discover_tiles": mocker.patch(
            "tokendito.user.discover_tiles", return_value=("https://tile", "label")
        ),
        "auth_roles": mocker.patch(
            "tokendito.user.aws.authenticate_to_roles", return_value="auth_tiles"
        ),
        "select_role": mocker.patch(
            "tokendito.user.aws.select_assumeable_role",
            return_value=(role_response, "arn:aws:iam::123456789012:role/pytest", "tile"),
        ),
        "assert_creds": mocker.patch(
            "tokendito.user.aws.assert_credentials", return_value={"Arn": "arn", "UserId": "id"}
        ),
        "set_profile_name": mocker.patch("tokendito.user.set_profile_name"),
        "set_local_credentials": mocker.patch("tokendito.user.set_local_credentials"),
        "set_device_token": mocker.patch("tokendito.user.HTTP_client.set_device_token"),
        "get_device_token": mocker.patch(
            "tokendito.user.HTTP_client.get_device_token", return_value=None
        ),
        "update_device_token": mocker.patch("tokendito.user.update_device_token"),
        "display_selected_role": mocker.patch("tokendito.user.display_selected_role"),
    }
    return mocks


def test_process_args_discovers_tiles(process_args_mocks):
    """Test the full process_args flow when no tile is configured."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    user.process_args(Namespace(user_config_profile="default"))

    assert mocks["config"].okta["org"] == "https://acme.okta.com"
    mocks["access_control"].assert_called_once_with(mocks["config"])
    mocks["discover_tiles"].assert_called_once_with("https://acme.okta.com")
    mocks["auth_roles"].assert_called_once_with(mocks["config"], ("https://tile", "label"))
    mocks["set_local_credentials"].assert_called_once_with(
        response=mocks["role_response"], role="pytest", region="us-east-1", output="json"
    )
    mocks["update_device_token"].assert_not_called()
    mocks["display_selected_role"].assert_called_once()


def test_process_args_preset_tile_and_skip_auth(process_args_mocks):
    """Test that a configured tile is used as-is, and auth can be skipped."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    mocks["config"].okta["tile"] = "https://tile/preset"
    user.process_args(Namespace(user_config_profile="default"), skip_auth=True)

    mocks["access_control"].assert_not_called()
    mocks["discover_tiles"].assert_not_called()
    assert mocks["config"].okta["tile"] == ("https://tile/preset", "")


def test_process_args_device_token(process_args_mocks):
    """Test that an existing device token is set and a new one is saved."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    mocks["config"].user["use_device_token"] = True
    mocks["config"].okta["device_token"] = "old-token"
    mocks["get_device_token"].return_value = "new-token"

    user.process_args(Namespace(user_config_profile="default"))

    mocks["set_device_token"].assert_called_once_with("https://acme.okta.com", "old-token")
    assert mocks["config"].okta["device_token"] == "new-token"
    mocks["update_device_token"].assert_called_once_with(mocks["config"])


def test_process_args_device_token_missing(process_args_mocks, caplog):
    """Test that a warning is logged when device tokens are on but none is stored."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    mocks["config"].user["use_device_token"] = True

    user.process_args(Namespace(user_config_profile="default"))

    mocks["set_device_token"].assert_not_called()
    assert "Device token unavailable for config profile default" in caplog.text


@pytest.mark.parametrize("quiet, expected", [(False, "configuration: "), (True, "quiet mode")])
def test_process_args_invalid_configuration(process_args_mocks, caplog, quiet, expected):
    """Test that process_args exits when the configuration is invalid."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    mocks["config"].user["quiet"] = quiet
    mocks["validate"].return_value = ["Bad org"]

    with pytest.raises(SystemExit) as err:
        user.process_args(Namespace(user_config_profile="default"))
    assert err.value.code == 1
    assert expected in caplog.text
    mocks["access_control"].assert_not_called()


def test_process_args_invalid_identity(process_args_mocks):
    """Test that process_args exits when AWS credentials cannot be verified."""
    from argparse import Namespace

    from tokendito import user

    mocks = process_args_mocks
    mocks["assert_creds"].return_value = {}

    with pytest.raises(SystemExit) as err:
        user.process_args(Namespace(user_config_profile="default"))
    assert err.value.code == 1
    mocks["set_local_credentials"].assert_not_called()


@pytest.mark.parametrize(
    "aliases, choice, expected_alias",
    [
        ({"123456789012": "prod", "210987654321": "dev"}, 0, "dev"),
        ({}, 1, "210987654321"),
    ],
)
def test_prompt_role_choices(mocker, capsys, aliases, choice, expected_alias):
    """Test that roles are listed, sorted, and the selected one is returned."""
    from tokendito import user

    roles = ["arn:aws:iam::123456789012:role/admin", "arn:aws:iam::210987654321:role/admin"]
    aut_tiles = {
        "https://tile": {
            "label": "AWS",
            "roles": roles,
            "saml": "saml",
            "saml_response_string": "saml_response",
        }
    }
    mocker.patch("tokendito.user.get_account_aliases", return_value=aliases)
    mocker.patch("tokendito.user.collect_integer", return_value=choice)

    ret = user.prompt_role_choices(aut_tiles)

    out = capsys.readouterr().out
    assert "AWS:" in out
    assert expected_alias in out
    assert aut_tiles["https://tile"]["aliases"] == aliases
    expected_role = roles[1] if expected_alias in ("dev", "210987654321") else roles[0]
    assert ret == (expected_role, "https://tile")


def test_handle_configure_subcommand(mocker):
    """Test the --configure subcommand dispatcher."""
    from argparse import Namespace

    from tokendito import user

    listing = mocker.patch("tokendito.user.configure_list")

    with pytest.raises(SystemExit) as err:
        user._handle_configure_subcommand(Namespace(configure="list"))
    assert err.value.code == 0
    listing.assert_called_once()

    listing.reset_mock()
    with pytest.raises(SystemExit) as err:
        user._handle_configure_subcommand(Namespace(configure="bogus"))
    assert err.value.code == 1
    listing.assert_not_called()


def test_process_options_version(mocker):
    """Test that --version displays the version and exits."""
    from argparse import Namespace

    from tokendito import user

    display = mocker.patch("tokendito.user.display_version")
    with pytest.raises(SystemExit) as err:
        user.process_options(Namespace(version=True, configure=False))
    assert err.value.code == 0
    display.assert_called_once()


def test_process_options_configure_writes_config(mocker):
    """Test that --configure loads sources, writes the configuration, and exits."""
    from argparse import Namespace

    from tokendito import user

    load = mocker.patch("tokendito.user._load_config_sources")
    sanitize = mocker.patch("tokendito.user.sanitize_config_values")
    update = mocker.patch("tokendito.user.update_configuration")

    with pytest.raises(SystemExit) as err:
        user.process_options(Namespace(version=False, configure=True))
    assert err.value.code == 0
    load.assert_called_once()
    sanitize.assert_called_once()
    update.assert_called_once()


def test_safe_load_ini_malformed(tmpdir):
    """Test that a malformed INI file is ignored instead of raising."""
    from tokendito import user

    path = tmpdir.join("bad.ini")
    path.write("this is not [ valid ini\n")
    assert user._safe_load_ini(str(path), "default") is None


@pytest.mark.parametrize(
    "char, current, expected_input, done, echoed",
    [
        ("\r", "abc", "abc", True, "\r\n"),
        ("\n", "abc", "abc", True, "\r\n"),
        ("\x7f", "abc", "ab", False, "\b \b"),
        ("\x08", "", "", False, ""),
        ("d", "abc", "abcd", False, "d"),
    ],
)
def test_process_char_echo(capsys, char, current, expected_input, done, echoed):
    """Test per-character processing of visible input."""
    from tokendito import user

    user_input, is_done, result = user._process_char_echo(char, current)
    assert user_input == expected_input
    assert is_done is done
    assert result == (expected_input if done else None)
    assert capsys.readouterr().out == echoed


def test_process_char_echo_ctrl_c():
    """Test that Ctrl+C raises KeyboardInterrupt."""
    from tokendito import user

    with pytest.raises(KeyboardInterrupt):
        user._process_char_echo("\x03", "abc")


@pytest.mark.parametrize(
    "char, current, echo, expected_input, done, echoed",
    [
        (b"\r", "abc", True, "abc", True, ""),
        (b"\n", "abc", False, "abc", True, ""),
        (b"\x08", "abc", True, "ab", False, "\b \b"),
        (b"\x7f", "abc", False, "ab", False, ""),
        (b"\x7f", "", True, "", False, ""),
        (b"d", "abc", True, "abcd", False, "d"),
        (b"d", "abc", False, "abcd", False, ""),
    ],
)
def test_process_windows_char(capsys, char, current, echo, expected_input, done, echoed):
    """Test per-character processing of Windows console input."""
    from tokendito import user

    assert user._process_windows_char(char, current, echo) == (expected_input, done)
    assert capsys.readouterr().out == echoed


def test_process_windows_char_ctrl_c():
    """Test that Ctrl+C raises KeyboardInterrupt on Windows."""
    from tokendito import user

    with pytest.raises(KeyboardInterrupt):
        user._process_windows_char(b"\x03", "abc", True)


@pytest.mark.skipif(sys.platform == "win32", reason="Uses Unix-only fcntl and pipes.")
def test_unix_read_nonblocking():
    """Test non-blocking reads return available data, or an empty string."""
    from tokendito import user

    read_fd, write_fd = os.pipe()
    try:
        assert user._unix_read_nonblocking(read_fd) == ""
        os.write(write_fd, b"hello")
        assert user._unix_read_nonblocking(read_fd) == "hello"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_unix_read_input_data_fallback(mocker):
    """Test that reading falls back to stdin when non-blocking reads fail."""
    from tokendito import user

    mocker.patch("tokendito.user._unix_read_nonblocking", side_effect=OSError)
    mocker.patch("sys.stdin", mocker.Mock(read=mocker.Mock(return_value="x")))
    assert user._unix_read_input_data(0) == "x"


def test_unix_input_loop_returns_input(mocker):
    """Test the Unix input loop collects characters until Enter."""
    from tokendito import user

    mocker.patch("tokendito.user.select.select", side_effect=[([], [], []), (["in"], [], [])])
    mocker.patch("tokendito.user._unix_read_input_data", return_value="ab\x7fc\r")
    assert user._unix_input_loop(0, 10) == "ac"


def test_unix_input_loop_timeout(mocker, capsys):
    """Test the Unix input loop returns None when the timeout expires."""
    from tokendito import user

    mocker.patch("tokendito.user.time.time", side_effect=[0, 100])
    assert user._unix_input_loop(0, 10) is None
    assert "Timeout after 10 seconds" in capsys.readouterr().out


@pytest.mark.parametrize("timeout", [0, 5])
def test_unix_secret_loop(mocker, capsys, timeout):
    """Test the Unix secret loop builds the secret and manages the alarm."""
    from tokendito import user

    mocker.patch("tokendito.user._unix_read_password_char", side_effect=["a", "b", "\b", "c", None])
    sig = mocker.patch("tokendito.user.signal.signal")
    alarm = mocker.patch("tokendito.user.signal.alarm")

    assert user._unix_secret_loop(0, timeout) == "ac"
    assert capsys.readouterr().out == "\r\n"
    if timeout:
        handler = sig.call_args[0][1]
        with pytest.raises(TimeoutError):
            handler(None, None)
        alarm.assert_has_calls([mocker.call(timeout), mocker.call(0)])
    else:
        sig.assert_not_called()
        alarm.assert_not_called()


@pytest.mark.parametrize("echo, expected_log", [(True, "User input: ab"), (False, "Secret")])
def test_windows_input_loop(mocker, capsys, caplog, echo, expected_log):
    """Test the Windows input loop reads characters until Enter."""
    import logging

    from tokendito import user

    caplog.set_level(logging.DEBUG, logger="tokendito.user")
    msvcrt = mocker.Mock()
    msvcrt.kbhit.side_effect = [False, True, True, True]
    msvcrt.getch.side_effect = [b"a", b"b", b"\r"]
    mocker.patch("tokendito.user.msvcrt", msvcrt, create=True)
    sleep = mocker.patch("tokendito.user.time.sleep")

    assert user._windows_input_loop(10, echo=echo) == "ab"
    sleep.assert_called_once()
    assert capsys.readouterr().out == ("ab\r\n" if echo else "\r\n")
    assert expected_log in caplog.text


def test_windows_input_loop_timeout(mocker, capsys):
    """Test the Windows input loop returns None when the timeout expires."""
    from tokendito import user

    mocker.patch("tokendito.user.msvcrt", mocker.Mock(), create=True)
    mocker.patch("tokendito.user.time.time", side_effect=[0, 100])
    assert user._windows_input_loop(10) is None
    assert "Timeout after 10 seconds" in capsys.readouterr().out


def test_windows_input_loop_cancelled(mocker, capsys):
    """Test the Windows input loop returns None on Ctrl+C."""
    from tokendito import user

    msvcrt = mocker.Mock()
    msvcrt.kbhit.return_value = True
    msvcrt.getch.return_value = b"\x03"
    mocker.patch("tokendito.user.msvcrt", msvcrt, create=True)
    assert user._windows_input_loop(0) is None
    assert "Input cancelled" in capsys.readouterr().out


@pytest.fixture
def raw_terminal(mocker):
    """Patch terminal handling so raw-mode code paths can run without a TTY."""
    stdin = mocker.Mock()
    stdin.fileno.return_value = 0
    mocker.patch("sys.stdin", stdin)
    termios = mocker.patch("tokendito.user.termios", create=True)
    mocker.patch("tokendito.user.tty", create=True)
    mocker.patch("tokendito.user.signal.alarm")
    return termios


def test_get_input_timeout_unix_no_tty(mocker, capsys):
    """Test the Unix timeout input falls back to input() without a terminal."""
    from tokendito import user

    mocker.patch("sys.stdin", None)
    mocker.patch("tokendito.user.input", return_value=" jane ", create=True)
    assert user._get_input_timeout_unix("User: ", 10) == "jane"
    assert capsys.readouterr().out == "User: "


@pytest.mark.parametrize(
    "loop_effect, expected, output",
    [
        (["jane"], "jane", ""),
        (KeyboardInterrupt, None, "Input cancelled"),
        (EOFError, None, "Input cancelled"),
    ],
)
def test_get_input_timeout_unix_raw(mocker, capsys, raw_terminal, loop_effect, expected, output):
    """Test the Unix timeout input in raw mode restores the terminal."""
    from tokendito import user

    mocker.patch("tokendito.user._unix_input_loop", side_effect=loop_effect)
    assert user._get_input_timeout_unix("User: ", 10) == expected
    assert output in capsys.readouterr().out
    raw_terminal.tcsetattr.assert_called_once()


def test_get_secret_input_timeout_unix_no_tty(mocker, capsys):
    """Test the Unix secret input falls back to getpass without a terminal."""
    from tokendito import user

    mocker.patch("sys.stdin", None)
    mocker.patch("tokendito.user.getpass", return_value="secret")
    assert user._get_secret_input_timeout_unix(None, 10) == "secret"
    assert capsys.readouterr().out == "Password: "


@pytest.mark.parametrize(
    "loop_effect, expected, output",
    [
        (["secret"], "secret", ""),
        (TimeoutError, None, "Timeout after 10 seconds"),
        (KeyboardInterrupt, None, "Input cancelled"),
    ],
)
def test_get_secret_input_timeout_unix_raw(
    mocker, capsys, raw_terminal, loop_effect, expected, output
):
    """Test the Unix secret input in raw mode handles results and errors."""
    from tokendito import user

    mocker.patch("tokendito.user._unix_secret_loop", side_effect=loop_effect)
    assert user._get_secret_input_timeout_unix("Secret: ", 10) == expected
    assert output in capsys.readouterr().out
    raw_terminal.tcsetattr.assert_called_once()


def test_get_input_timeout_windows(mocker, capsys):
    """Test the Windows timeout input uses msvcrt when available."""
    from tokendito import user

    mocker.patch("tokendito.user.msvcrt", mocker.Mock(), create=True)
    loop = mocker.patch("tokendito.user._windows_input_loop", return_value="jane")
    assert user._get_input_timeout_windows("User: ", 10) == "jane"
    loop.assert_called_once_with(10, echo=True)
    assert capsys.readouterr().out == "User: "


class _UnavailableMsvcrt:
    """Stand-in for an msvcrt module that cannot be used."""

    @property
    def getch(self):
        """Simulate msvcrt being unavailable."""
        raise ImportError


def test_get_input_timeout_windows_fallback(mocker):
    """Test the Windows timeout input falls back to input() without msvcrt."""
    from tokendito import user

    mocker.patch("tokendito.user.msvcrt", _UnavailableMsvcrt(), create=True)
    mocker.patch("tokendito.user.tty_assertion")
    mocker.patch("tokendito.user.input", return_value=" jane ", create=True)
    assert user._get_input_timeout_windows("User: ", 10) == "jane"


@pytest.mark.parametrize("message, expected", [(None, "Password: "), ("Pin: ", "Pin: ")])
def test_get_secret_input_timeout_windows(mocker, capsys, message, expected):
    """Test the Windows secret input uses msvcrt without echo."""
    from tokendito import user

    mocker.patch("tokendito.user.msvcrt", mocker.Mock(), create=True)
    loop = mocker.patch("tokendito.user._windows_input_loop", return_value="secret")
    assert user._get_secret_input_timeout_windows(message, 10) == "secret"
    loop.assert_called_once_with(10, echo=False)
    assert capsys.readouterr().out == expected


def test_get_secret_input_timeout_windows_fallback(mocker):
    """Test the Windows secret input falls back to getpass without msvcrt."""
    from tokendito import user

    mocker.patch("tokendito.user.msvcrt", _UnavailableMsvcrt(), create=True)
    getpass = mocker.patch("getpass.getpass", return_value="secret")
    assert user._get_secret_input_timeout_windows(None, 10) == "secret"
    getpass.assert_called_once_with("Password: ")
