# Running tokendito with Docker

Using Docker eliminates the need to install tokendito and its requirements. Images are published to
[Docker Hub](https://hub.docker.com/r/tokendito/tokendito).

## Table of contents

- [Docker Content Trust](#docker-content-trust)
- [Building the container image](#building-the-container-image)
- [Running the container image](#running-the-container-image)
- [Volume mappings](#volume-mappings)
- [Passing command line arguments](#passing-command-line-arguments)
- [Using tokendito profiles](#using-tokendito-profiles)

## Docker Content Trust

Images are no longer signed with [Docker Content Trust](https://docs.docker.com/engine/security/trust/) (DCT),
which Docker has retired. Unset `DOCKER_CONTENT_TRUST` before pulling. With DCT enabled, new tags fail to pull
and previously signed tags (such as `latest`) resolve to older images.

## Building the container image

To build the image from source, clone the repository and run `docker build` from the repository root, where
the `Dockerfile` is located:

```shell
git clone https://github.com/dowjones/tokendito.git
cd tokendito
docker build -t tokendito .
```

Then use `tokendito` instead of `tokendito/tokendito` in the commands below:

```shell
docker run --rm -it tokendito --version
```

## Running the container image

Run tokendito with the `docker run` command:

```shell
docker run --rm -it tokendito/tokendito --version
```

Set the `-it` flags to enable an interactive terminal session.

## Volume mappings

You must map a volume in the Docker command to allow tokendito to write AWS credentials to your local
filesystem. This is done with the `-v` flag. See the
[Docker documentation](https://docs.docker.com/engine/reference/commandline/run/#-mount-volume--v---read-only)
for the syntax. Tokendito uses these directories in the container:

- `/app/.aws/` (AWS credential storage)
- `/app/.config/tokendito/` (tokendito profile storage)

`/app` is the home directory in the container and must be defined explicitly. You can cover both directories by
mapping a single volume to the container home directory, or map several volumes if you have custom configuration
locations and need more granularity.

| Host OS | Extra flags                | Host path to container path                                                    |
|---------|----------------------------|--------------------------------------------------------------------------------|
| Windows | none                       | `%USERPROFILE%\.aws` to `/app/.aws`, `%USERPROFILE%\.config` to `/app/.config` |
| macOS   | none                       | `$HOME/.aws` to `/app/.aws`, `$HOME/.config` to `/app/.config`                 |
| Linux   | `--user $(id -u):$(id -g)` | `$HOME/.aws` to `/.aws`, `$HOME/.config` to `/.config`                         |

On Linux you must specify the user and group IDs for the mount mappings to work as expected, and the mount
points within the container move to a different location.

On Windows:

```powershell
docker run --rm -it -v "%USERPROFILE%\.aws":/app/.aws -v "%USERPROFILE%\.config":/app/.config tokendito/tokendito
```

On macOS:

```shell
docker run --rm -it -v "$HOME/.aws":/app/.aws -v "$HOME/.config":/app/.config tokendito/tokendito
```

On Linux:

```shell
docker run --user $(id -u):$(id -g) --rm -it -v "$HOME/.aws":/.aws -v "$HOME/.config":/.config tokendito/tokendito
```

## Passing command line arguments

Tokendito command line arguments are supported as well.

**NOTE**: The following examples map the entire home directory for simplicity. This is not recommended, as it
exposes too much data to the running container.

```shell
docker run --rm -it -v "$HOME":/app tokendito/tokendito \
  --okta-tile https://acme.okta.com/home/amazon_aws/000000000000000000x0/123 \
  --username username@example.com \
  --okta-mfa push \
  --aws-output json \
  --aws-region us-east-1 \
  --aws-profile my-profile-name \
  --aws-role-arn arn:aws:iam::000000000000:role/role-name
```

## Using tokendito profiles

Tokendito profiles are supported in containers, provided the proper volume mapping exists:

```shell
docker run --rm -it -v "$HOME":/app tokendito/tokendito \
  --profile my-profile-name
```
