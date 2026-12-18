# Releasing (for maintainers)

How a version of the desktop app is cut and published. Contributors don't need any of this.

This repository is exported from ExtraTunnel's private monorepo, which is the source of truth (see [CONTRIBUTING.md](../CONTRIBUTING.md#pull-requests)). Releases are tagged here, on a "Sync from monorepo" commit.

## Checklist

1. **Version.** Set `version` in `app/pyproject.toml` and `VERSION` in `app/extratunnel/config.py` (semantic versioning).
2. **Changelog.** Move the `Unreleased` entries in [CHANGELOG.md](../CHANGELOG.md) under the new version and date.
3. **Privacy.** If a network call changed, check that [privacy.md](privacy.md), the README table and the app's Settings agree.
4. **Tests.** CI is green on `main`, including the **Desktop app** workflow (macOS and Windows builds with a smoke test of each frozen app); run it by hand from the Actions tab if the pull requests didn't.
5. **Build, sign and notarise** as described in [desktop/RELEASING.md](../desktop/RELEASING.md). Signing identities, notary credentials and Windows certificates stay in the maintainers' keychains and are never committed or stored as plain repository secrets.
6. **Check by hand** on a clean Mac and a clean Windows PC: install, first run, Connect (password dialog answered and cancelled), real AI traffic, Disconnect, quit, uninstall.
7. **Tag and publish.** Tag `v<version>`, create a GitHub release from the tag with the changelog section as notes, attach the `.dmg` and `Setup.exe` with their SHA-256 sums, then update the download on extratunnel.ai.

## One-time repository setup

- **CLA signatures:** create the `cla-signatures` branch (`git switch --orphan cla-signatures && git commit --allow-empty -m "CLA signatures" && git push origin cla-signatures`), protect it from force-pushes and deletion without requiring pull requests, and allow Actions read and write permissions (see `.github/workflows/cla.yml`).
- **Required checks on `main`:** CI and `CLAAssistant`.
- **Private vulnerability reporting:** on, in Settings > Code security.
