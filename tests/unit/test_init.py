# vim: set filetype=python ts=4 sw=4
# -*- coding: utf-8 -*-
"""Unit tests, and local fixtures for the Tokendito module."""

import os
import sys

import semver

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "src"
    ),
)


def test_import_location():
    """Ensure module imported is the local one."""
    import tokendito

    local_path = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        + "/../src/tokendito/__init__.py"
    )
    imported_path = os.path.realpath(tokendito.__file__)
    assert imported_path.startswith(local_path)


def test_semver_version():
    """Ensure the package version is semver compliant."""
    from tokendito import __version__ as version

    assert semver.VersionInfo.parse(version)


def test_main_entry_points(mocker):
    """Ensure the package entry points delegate to the command interface."""
    from tokendito import __main__
    from tokendito import tokendito

    cmd = mocker.patch("tokendito.user.cmd_interface", return_value=0)
    assert __main__.main(["--version"]) == 0
    assert tokendito.main(["--version"]) == 0
    assert cmd.call_count == 2


def test_main_interrupted(mocker, capsys):
    """Ensure a keyboard interrupt exits cleanly."""
    from tokendito import __main__

    mocker.patch("tokendito.user.cmd_interface", side_effect=KeyboardInterrupt)
    try:
        __main__.main([])
    except SystemExit as err:
        assert err.code == 1
    assert "Interrupted" in capsys.readouterr().out
