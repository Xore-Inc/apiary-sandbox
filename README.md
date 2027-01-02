# apiary-sandbox

The malware sandboxes of [APIARY](https://github.com/Xore-Inc/APIARY): the Linux
and Windows detonation guests, CAPE, GHOSTS, the egress gateway and the live
view. The code was split out of APIARY with its history (APIARY-4111). `APIARY-123`
in an old commit message means issue or pull request 123 of the APIARY
repository.

Documentation: [docs/sandbox/README.md](docs/sandbox/README.md).

## What stays in APIARY

The other Swarm stacks, the Arcane manifest, the host installer and the host-file drift
check (the `cape-mongo` stack file moved here). Samples never leave the homeserver and run only inside the sandbox
guests; this repository holds no samples or captures.

## Installing on a host

The installers under `sandbox/` run from a checkout of this repository. APIARY
pins the commit they are run from.

`scripts/lib/task-container.sh` is a copy of the file in APIARY, which owns it.
Change it there first and copy it here.

## What the backend relies on

[`contract/`](contract/README.md) holds the versioned run options and result
and status formats. The backend pins a copy.

## Tests

Python 3.15, with `pytest`, `pyyaml` and `jsonschema` (MIT, used by the
contract tests only). Linting, formatting and the public-repository
checks come from the shared workflows of apiary-build.
`.github/workflows/ci.yml` lists every command. Checks that need KVM (network
mode gates, guest isolation, golden images) run on the host, not in CI.

## Bugs, ideas and questions

Read [how to open an issue](https://github.com/Xore-Inc/.github/blob/main/HOW-TO-OPEN-AN-ISSUE.md) first. Only the team opens pull requests.
