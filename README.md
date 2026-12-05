# Tokendito

![Tokendito logo](https://raw.githubusercontent.com/dowjones/tokendito/main/docs/tokendito.png)

## Generate temporary AWS credentials via Okta

[![PyPI version](https://img.shields.io/pypi/v/tokendito)](https://pypi.org/project/tokendito/)
[![Tests status](https://img.shields.io/github/actions/workflow/status/dowjones/tokendito/test.yml?label=tests)](https://github.com/dowjones/tokendito/actions)
[![Supported Python versions](https://img.shields.io/pypi/pyversions/tokendito?color=blueviolet)](https://pypi.org/project/tokendito/)
[![Inclusive language check (woke)](https://img.shields.io/github/actions/workflow/status/dowjones/tokendito/woke.yml?label=woke)](https://github.com/dowjones/tokendito/actions)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-ff69b4)](https://github.com/dowjones/tokendito/blob/main/LICENSE.txt)
[![Platforms: Mac, Windows, Linux](https://img.shields.io/badge/OS-Mac%2C%20Windows%2C%20Linux-9cf)](https://github.com/dowjones/tokendito/)
[![Test coverage](https://img.shields.io/coverallsCoverage/github/dowjones/tokendito)](https://coveralls.io/github/dowjones/tokendito)
[![PyPI downloads per month](https://img.shields.io/pypi/dm/tokendito)](https://pypistats.org/packages/tokendito)

![Terminal demo: signing in to Okta and choosing an AWS role with tokendito](https://raw.githubusercontent.com/dowjones/tokendito/main/docs/tokendito-scaled.gif)

Use `tokendito` to generate temporary AWS credentials via Okta for programmatic authentication to AWS. Tokendito
signs you into Okta and uses your existing AWS integration to broker a SAML assertion into your AWS accounts,
returning [STS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html) tokens into your local
`~/.aws/credentials` file.

## Table of contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Getting started](#getting-started)
- [Docker](#docker)
- [Documentation](#documentation)
- [Changelog and releases](#changelog-and-releases)
- [Contributing](#contributing)

## How it works

1. Tokendito signs you into Okta, prompting for your password and MFA as needed.
1. It opens your Okta AWS tile and retrieves the SAML assertion.
1. It discovers the AWS roles available to you and lets you choose one.
1. It calls AWS STS `AssumeRoleWithSAML` over HTTPS to exchange the assertion for temporary credentials.
1. It writes the credentials to `~/.aws/credentials`, under the profile name you choose.

Tokendito calls the global STS endpoint (`https://sts.amazonaws.com/`). Partitions that require a regional STS
endpoint, such as China and GovCloud, are not supported. See the
[upgrade notes](https://github.com/dowjones/tokendito/blob/main/CHANGELOG.md#upgrading-to-260) for details.

## Requirements

- Python 3.11 to 3.15, or a working Docker environment
- AWS account(s) federated with Okta

## Installation

Install from PyPI with pip:

```shell
pip install tokendito
```

Or install it in an isolated environment with [pipx](https://pipx.pypa.io/):

```shell
pipx install tokendito
```

For a system-wide install for multiple users, see the
[installation guide](https://github.com/dowjones/tokendito/blob/main/docs/README.md#installation).

## Getting started

1. Run `tokendito --configure`. It asks for your Okta organization or AWS tile URL and your username, and saves them
   for later runs.
1. Run `tokendito`.

Your settings are saved in `tokendito.ini`, in the platform-specific location below. Run `tokendito --help` to
see the exact path on your system.

| Platform | Configuration file                                          |
|----------|-------------------------------------------------------------|
| Linux    | `~/.config/tokendito/tokendito.ini`                         |
| macOS    | `~/Library/Preferences/tokendito/tokendito.ini`             |
| Windows  | `%USERPROFILE%\AppData\Local\tokendito\tokendito.ini`       |

See the [configuration file reference](https://github.com/dowjones/tokendito/blob/main/docs/tokendito.ini.md)
for the format and for defining several profiles in one file.

**NOTE**: Advanced users may shorten the `tokendito` interaction to a
[single command](https://github.com/dowjones/tokendito/blob/main/docs/README.md#single-command-usage).

Have multiple Okta tiles to switch between? View our
[multi-tile guide](https://github.com/dowjones/tokendito/blob/main/docs/README.md#multi-tile-guide).

## Docker

You can run tokendito from the [Docker Hub image](https://hub.docker.com/r/tokendito/tokendito) instead of
installing it:

```shell
docker run --rm -it tokendito/tokendito --version
```

To save credentials on your machine, map volumes for `.aws` and `.config`. For volume mappings per operating
system, argument examples, and notes on Docker Content Trust, see the
[Docker guide](https://github.com/dowjones/tokendito/blob/main/docs/docker.md).

## Documentation

Tips, tricks, troubleshooting, examples, and more are in the
[documentation](https://github.com/dowjones/tokendito/blob/main/docs/README.md).

## Changelog and releases

See [CHANGELOG.md](https://github.com/dowjones/tokendito/blob/main/CHANGELOG.md) for the detailed changelog, and
[Releases](https://github.com/dowjones/tokendito/releases) for published versions.

## Contributing

Contributions are welcome! See the [guide](https://github.com/dowjones/tokendito/blob/main/docs/CONTRIBUTING.md).
