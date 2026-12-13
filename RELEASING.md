# Releasing cloak-mcp

A release is one tag push. The `Release` workflow then tests the code, publishes the sdist and
wheel to PyPI by trusted publishing (no API token is stored anywhere), and pushes a multi-arch
image to `ghcr.io/mrwalker511/cloak-mcp:<version>` and `:latest`.

## One-time setup

Do these once, before the first tag.

1. **PyPI account.** Sign in at https://pypi.org (create the account if needed) and turn on
   two-factor authentication.
2. **PyPI trusted publisher.** On https://pypi.org/manage/account/publishing/ add a *pending*
   publisher (the project does not exist yet, so this reserves it for this workflow):
   - PyPI project name: `cloak-mcp`
   - Owner: `mrwalker511`
   - Repository name: `cloak-mcp`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
3. **TestPyPI (optional rehearsal).** Same as step 2 on https://test.pypi.org (a separate
   account), with environment name `testpypi`.
4. **GitHub environments.** In the repository, Settings > Environments, create `pypi` and
   (optionally) `testpypi`. Add yourself as a required reviewer on `pypi`, so every PyPI upload
   waits for your click.
5. **GitHub Actions.** Settings > Actions > General: allow actions, and allow the
   `pypa/gh-action-pypi-publish` and `docker/*` actions if you restrict which actions may run.
   No secrets need to be added: PyPI uses OIDC and GHCR uses the built-in `GITHUB_TOKEN`.

## Cutting a release

1. **Set the version** in all four places (the `test_release_metadata.py` tests fail if they
   disagree):
   - `pyproject.toml`: `version`
   - `src/cloak_mcp/__init__.py`: the fallback `__version__`
   - `server.json`: top-level `version` and `packages[0].version`
2. **Update `CHANGELOG.md`**: replace `Unreleased` with today's date.
3. **Merge to `main`** through a pull request and wait for CI to pass (tests on 3.11 to 3.13,
   wheel smoke test, Docker smoke test with `--network none`).
4. **Rehearse on TestPyPI (optional).** Actions > Release > Run workflow on `main`. Then:

   ```bash
   python -m venv /tmp/tp && /tmp/tp/bin/pip install \
     --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ \
     cloak-mcp==0.1.0
   /tmp/tp/bin/cloak-mcp --version
   ```

   TestPyPI will not take the same version twice, so a second rehearsal needs a new version.
5. **Tag and push** (the tag must be `v` plus the pyproject version, or the workflow stops):

   ```bash
   git checkout main && git pull
   git tag -a v0.1.0 -m "cloak-mcp 0.1.0"
   git push origin v0.1.0
   ```

6. **Approve the `pypi` deployment** when the workflow asks.
7. **First release only: make the image public.** GHCR creates new packages as private. Open
   https://github.com/users/mrwalker511/packages/container/package/cloak-mcp > Package
   settings > Change visibility > Public. Until you do, `docker run ghcr.io/mrwalker511/cloak-mcp`
   fails for everyone else.

## Check the release

```bash
uvx cloak-mcp --version                                   # cloak-mcp 0.1.0
docker run --rm --network none ghcr.io/mrwalker511/cloak-mcp:latest --version

# Full MCP handshake, tool list and a real redaction, from a checkout:
python scripts/smoke_test.py --expect-version 0.1.0 -- uvx cloak-mcp
python scripts/smoke_test.py --expect-version 0.1.0 -- \
  docker run -i --rm --network none ghcr.io/mrwalker511/cloak-mcp:latest
```

Then, if you want release notes on GitHub, create a release from the tag and paste the
`CHANGELOG.md` section.

## MCP registry (after PyPI is live)

`server.json` lists the PyPI package. The registry confirms you own it by finding
`mcp-name: io.github.mrwalker511/cloak-mcp` in the PyPI description (the first line of the
README), so publish here only after the PyPI release is up.

```bash
# Install the publisher CLI (see https://github.com/modelcontextprotocol/registry for other ways)
brew install mcp-publisher
mcp-publisher login github
mcp-publisher publish
```

The Docker image already carries the `io.modelcontextprotocol.server.name` label, so it can be
added to `server.json` as an `oci` package in a later release once the image is public.
