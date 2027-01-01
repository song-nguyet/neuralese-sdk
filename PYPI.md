# Publishing `neuralese-sdk` to PyPI

**Status (2027-01-01):** not yet published. `https://pypi.org/pypi/neuralese-sdk/json` returns **404**. GitHub release `v4.3.0` now carries the wheel/sdist and CLI assets; a `publish_pypi.yml` dispatch on tag `v4.3.0` failed with `invalid-publisher` until the pending publisher below is created. This page is the runbook for the first PyPI upload.

## Recommended: trusted publishing (no token)

The repository contains `.github/workflows/publish_pypi.yml`. It builds the sdist/wheel, runs `twine check`, and publishes with `pypa/gh-action-pypi-publish` using GitHub OIDC. No PyPI password or API token is stored in GitHub. The same build/check/install path runs in CI on every push, so packaging breakage is caught before a release.

### One-time setup (owner, web UI)

1. Sign in to PyPI with the maintainer account.
2. Open <https://pypi.org/manage/account/publishing/>.
3. Under **Add a new pending publisher**, choose GitHub and enter:
   - **PyPI project name:** `neuralese-sdk`
   - **Owner:** `song-nguyet`
   - **Repository name:** `neuralese-sdk`
   - **Workflow name:** `publish_pypi.yml`
   - **Environment name:** `pypi`
4. Save. This creates a pending trusted publisher for a project that does not exist yet.
5. Optional: in GitHub, **Settings → Environments**, create `pypi` and add protection rules (for example, required reviewers) if desired.

### Publish

1. GitHub → **Actions** → **Publish Python package to PyPI** → **Run workflow**.
2. Use ref `v4.3.0` (the tag that contains the release metadata).
3. Wait for the green run. The job publishes `neuralese_sdk-4.3.0-py3-none-any.whl` and `neuralese_sdk-4.3.0.tar.gz`.

### Verify

```bash
curl -fsSL https://pypi.org/pypi/neuralese-sdk/json \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["info"]["version"], sorted(d["releases"]))'
python3 -m pip install --no-cache-dir neuralese-sdk==4.3.0
python3 -c 'import neuralese_sdk; print(neuralese_sdk.__version__)'
```

Expected: `4.3.0`, and the package imports.

## Fallback: API token

If trusted publishing is not available, create a PyPI API token scoped to the `neuralese-sdk` project and add it as the GitHub secret `PYPI_API_TOKEN`. Then either:

- run `python -m twine upload dist/*` locally with `TWINE_USERNAME=__token__` and `TWINE_PASSWORD=<token>`, or
- add `password: ${{ secrets.PYPI_API_TOKEN }}` to the publish step (not the default; OIDC is preferred).

Never commit a token. PyPI versions are immutable: once `4.3.0` is uploaded, bump the version for any change.

## Release assets are immutable

The release workflow now runs only on `release: published` or manual dispatch; it no longer runs on every push to `main`. This prevents a push from rebuilding and clobbering the assets attached to `v4.1.0` (a historical example; the same protection applies to `v4.2.0`). To rebuild assets for an existing tag, run **Build & Attach Release Assets** with that tag.

## Bản tóm tắt tiếng Việt

Bản `v4.3.0` đã có wheel/sdist trên GitHub Release nhưng **chưa có trên PyPI** (404). Cách khuyến nghị: bật trusted publishing một lần trên PyPI (project `neuralese-sdk`, owner `song-nguyet`, repo `neuralese-sdk`, workflow `publish_pypi.yml`, environment `pypi`), sau đó chạy workflow **Publish Python package to PyPI** với ref `v4.3.0`. Không cần lưu token. Kiểm tra bằng `curl https://pypi.org/pypi/neuralese-sdk/json` và `pip install neuralese-sdk==4.3.0`.
