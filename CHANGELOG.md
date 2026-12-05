# Changelog

All notable changes to tokendito are listed here. The format follows [Keep a Changelog][kac], and tokendito
uses [Semantic Versioning][semver].

Patch releases without an entry below (2.1.1–2.1.3, 2.3.1–2.3.3, 2.4.1, 2.4.2) and releases before 2.0.0 are
described on the [GitHub Releases][releases] page.

## [2.6.0] - Unreleased

### Upgrading to 2.6.0

Most users only need `pip install --upgrade tokendito`. Read on if you run tokendito from a source checkout,
build it yourself, or depend on its AWS behavior.

- **botocore is no longer installed.** tokendito now calls AWS STS over HTTPS itself. If another tool in
  the same virtual environment imported botocore or boto3 without declaring it, install it explicitly.
- **AWS SDK settings no longer apply to tokendito's STS call.** The call always goes to the global endpoint
  `https://sts.amazonaws.com/`, so `AWS_STS_REGIONAL_ENDPOINTS`, `AWS_CA_BUNDLE`, `AWS_ENDPOINT_URL*`, and
  `~/.aws/config` settings such as `sts_regional_endpoints` are ignored. For proxies and custom CAs, use the
  `requests` equivalents: `HTTPS_PROXY`, `NO_PROXY`, and `REQUESTS_CA_BUNDLE`. Partitions that need a
  regional STS endpoint (China, GovCloud) are not supported.
- **The extra `sts:GetCallerIdentity` call is gone.** tokendito now trusts the identity returned by
  `AssumeRoleWithSAML`, so one fewer request shows up in CloudTrail.
- **Source checkouts use the `src/` layout.** The package moved from `tokendito/` to `src/tokendito/`.
  - Run from a checkout with `pip install -e .` and then `tokendito`, or `python -m tokendito` with
    `PYTHONPATH=src`. Use `python src/tokendito/tokendito.py` instead of `python tokendito/tokendito.py`.
  - Recreate editable installs made before this release (`pip install -e .` again), since they point at the
    old path.
  - Update any scripts, IDE run configurations, or coverage settings that reference `tokendito/` directly.
- **`setup.py` is gone.** Package metadata lives in `pyproject.toml`. Build with `python -m build` instead
  of `python setup.py sdist bdist_wheel`, and install with `pip install .` instead of
  `python setup.py install`. Runtime dependencies are still read from `requirements.txt`.
- **The Docker image** now contains only `src/tokendito/` and `LICENSE.txt` under `/app`. If you extended
  the image and relied on `README.md`, `AUTHORS.md`, or other repository files being present, copy them in
  yourself. The entry point script moved from `/app/tokendito/tokendito.py` to
  `/app/src/tokendito/tokendito.py`; update it if you override `--entrypoint`. Plain `docker run` usage and
  the `tokendito` user (UID 5678) are unchanged.

- **Python 3.10 is no longer supported.** tokendito now requires Python 3.11 or newer, since 3.10 reached
  end of life in October 2026.

### Added

- `--aws-profile-suggestion {role,account_role}` (also `TOKENDITO_AWS_PROFILE_SUGGESTION` and
  `aws_profile_suggestion`) chooses how the suggested AWS profile name is built. `account_role` suggests
  `<account_alias>_<role_name>`, for accounts that share role names.
- Support for Python 3.13, 3.14, and 3.15.
- A development container (`.devcontainer/`) that matches the CI environment.
- Contract tests that run the Okta and AWS response parsers against sanitized, realistic pages.
- CI fails if total test coverage drops below 75%.
- Dependabot updates for GitHub Actions, the Docker base image, and the dev container, in addition to pip.

### Changed

- AWS STS `AssumeRoleWithSAML` is called directly over HTTPS instead of through botocore (see
  [Upgrading to 2.6.0](#upgrading-to-260)).
- The package uses the `src/` layout, and its metadata moved from `setup.py` to `pyproject.toml`.
- Release builds use `python -m build`.
- The Docker image copies only the files it needs and installs dependencies in a separate, cached layer.
- The configuration precedence documentation is now a single table, and includes interactive prompts,
  built-in defaults, and the exceptions to the order.

### Removed

- The `botocore` runtime dependency, and the `moto` development dependency.
- `setup.py`.

### Fixed

- On Okta Identity Engine orgs, a `/.well-known/oauth-authorization-server` response that is not a JSON
  object, such as an HTML page from a proxy or a wrong `okta_org`, now exits with an error naming the URL,
  instead of an unhandled exception.
- Stopped using the deprecated `text=` argument to BeautifulSoup's `find_all()`.
- `tox` now lists the Python versions tokendito supports (3.11–3.15) instead of 3.7–3.11.

## [2.5.2] - 2026-12-04

### Fixed

- Docker images publish to Docker Hub again. Images are no longer signed with Docker Content Trust, which
  Docker has retired. Unset `DOCKER_CONTENT_TRUST` before pulling. With DCT enabled, new tags fail to pull
  and previously signed tags (such as `latest`) resolve to older images.

No changes to the Python package.

## [2.5.1] - 2026-12-03

### Fixed

- CLI flags for `--quiet`, `--use-device-token`, and `--login-timeout` no longer override values set via
  ini file or environment variable when left unset.

### Changed

- Dependency updates: botocore, beautifulsoup4, requests, platformdirs, pytest, black, moto.

## [2.5.0] - 2026-03-19

### Added

- Support for multiple AWS profiles in a single configuration file.
- Cross-platform input timeout with configurable login timeout (default: disabled).
- Configuration listing with `--configure list`, which shows current settings and their sources.
- System-wide installation instructions for multi-user environments.
- Monthly Docker image rebuild to keep base layers current (fixes #164).

## [2.4.0] - 2023-12-19

### Added

- Support for Okta question MFA.

### Fixed

- Many bug fixes and contributions.

## [2.3.0] - 2023-11-15

### Added

- Basic OIE support while forcing Classic mode. This works with locally enabled OIE organizations, but not
  with organizations that chain authentication in mixed OIE/Classic environments.
- Saving the Device Token ID for later reuse.

### Fixed

- Miscellaneous bug fixes.

## [2.2.0] - 2023-11-14

### Added

- Shared HTTP client to use keepalives and Python's connection pool (by @fsilvamaia).
- Support for Step-Up Authorization (by @ruhulio).

### Fixed

- Miscellaneous bug fixes.

## [2.1.0] - 2023-05-19

### Added

- IdP redirection.
- Docker support (by @opis-mark).
- Interactive support for AWS profile names (by @opis-mark).
- Docker container signing, so you can verify you are running a 'certified' tokendito container.

### Fixed

- Miscellaneous bug fixes.

## [2.0.0] - 2023-01-13

This is a breaking release: your configuration needs to be updated, the command line arguments have
changed, and support for Python < 3.7 has been removed.

### Added

- Extended configuration capabilities.
- Masking of secrets in output logs.
- Automatic discovery of AWS URLs.
- Setting the logging level via both the INI file and environment variables.
- Support for Python 3.9, 3.10, and 3.11.

### Changed

- The config file location is platform dependent and follows the XDG standard.
- Modernized output.
- The MFA method uses partial matching instead of strict matching.

### Fixed

- Authentication with Duo.
- Many other fixes.

[kac]: https://keepachangelog.com/en/1.1.0/
[semver]: https://semver.org/spec/v2.0.0.html
[releases]: https://github.com/dowjones/tokendito/releases
[2.6.0]: https://github.com/dowjones/tokendito/compare/2.5.2...2.6.0
[2.5.2]: https://github.com/dowjones/tokendito/compare/2.5.1...2.5.2
[2.5.1]: https://github.com/dowjones/tokendito/compare/2.5.0...2.5.1
[2.5.0]: https://github.com/dowjones/tokendito/compare/2.4.2...2.5.0
[2.4.0]: https://github.com/dowjones/tokendito/compare/2.3.3...2.4.0
[2.3.0]: https://github.com/dowjones/tokendito/compare/2.2.0...2.3.0
[2.2.0]: https://github.com/dowjones/tokendito/compare/2.1.3...2.2.0
[2.1.0]: https://github.com/dowjones/tokendito/compare/2.0.0...2.1.0
[2.0.0]: https://github.com/dowjones/tokendito/releases/tag/2.0.0
