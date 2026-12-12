# Releasing

## Once, before the first release

1. Check the name is still free: `https://pypi.org/project/agentypes/` should 404.
2. On PyPI, add a pending trusted publisher: project `agentypes`, this repository, workflow `release.yml`, environment `pypi`. No API token is needed.
3. In the repository settings, create the `pypi` environment (optionally with required reviewers) and enable private vulnerability reporting.

## Every release

1. Move the Unreleased entries in `CHANGELOG.md` under the new version and date.
2. Bump `version` in `pyproject.toml` and the expected version in `tests/test_public_api.py`.
3. Merge to `main` with CI green.
4. `git tag vX.Y.Z && git push origin vX.Y.Z`. The release workflow checks the tag matches the version, builds, runs `twine check`, and publishes to PyPI.
5. Create the GitHub release from the tag with the changelog section as notes.
