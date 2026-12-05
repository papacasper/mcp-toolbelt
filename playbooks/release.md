# Release mcp-toolbelt

Goal: a GitHub Release `vX.Y.Z` from a semver tag. Pre-releases are tags too
(`vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N`, `vX.Y.Z-rc.N`) and are published with
`gh release create --prerelease`. Work happens on a short-lived branch. Nothing
merges to main until it is ready to release. A stable release is deployed to
the mail host only after PapaCasper says to. A pre-release is never deployed.

## Pre-release rules

Versions are `X.Y.Z` with an optional `-alpha.N`, `-beta.N`, or `-rc.N`.
`scripts/release` accepts nothing else. Pre-releases are tags, not branches.

| Stage | Example | Use it when | Published as |
|---|---|---|---|
| alpha | `1.5.0-alpha.1` | the change is on a branch and not ready for main | GitHub pre-release |
| beta | `1.5.0-beta.1` | the change is feature-complete and waiting on a check | GitHub pre-release |
| rc | `1.5.0-rc.1` | no known problems left before stable | GitHub pre-release |
| stable | `1.5.0` | the rc had no new problems | GitHub release, then deploy only with a go-ahead |

- Order within one `X.Y.Z`: alpha < beta < rc < stable. Do not go backwards.
- Bump `N` for another build of the same stage (`beta.1` then `beta.2`). Start each stage at `.1`.
- A version that adds behavior is a minor bump. A version that only fixes bugs is a patch bump.
- Develop on a short-lived branch. Merge to main only when that version is ready for `scripts/release`.

## Branch protection

Main rejects direct pushes. `scripts/release` never pushes a commit to main.

1. The first `scripts/release X.Y.Z` runs on a clean main that matches `origin/main`. It runs the tests, then commits `Release vX.Y.Z` on a new branch `release/vX.Y.Z` (version fields, and discovery files only if they are tracked). It pushes that branch and opens the pull request. It does not tag.
2. Merge that pull request.
3. The second `scripts/release X.Y.Z` runs on the updated main. `package.json` and `server.json` already say `X.Y.Z`, so it tags `vX.Y.Z`, pushes the tag only, and creates the GitHub release. The notes are the `## X.Y.Z` section of `CHANGELOG.md`. A pre-release passes `--prerelease`.

## Steps

1. On the short-lived branch, write the user-facing bullets under a new `## X.Y.Z` section at the top of `CHANGELOG.md` (move anything under `## Unreleased` into it). Merge that branch when the change is ready. Do not tag yet.
2. Check out main, pull, and confirm the tree is clean. Run `scripts/release X.Y.Z`.
3. Merge the `release/vX.Y.Z` pull request. The commit subject is `Release vX.Y.Z` with no attribution trailer.
4. Update local main and run `scripts/release X.Y.Z` again. It tags and publishes.
5. Deploy only a stable release, and only after PapaCasper's go-ahead. Skip this step for every pre-release.

`1.4.0` is the baseline already recorded in `CHANGELOG.md`, `package.json`, and `server.json`. It was not cut by `scripts/release` and it has no tag. Do not run `scripts/release 1.4.0` unless the intent is to tag and publish that baseline. The next cut is a higher version.

## Verify

- `scripts/release` exits 0. The first run prints the `release/vX.Y.Z` branch. The second prints `release: published vX.Y.Z`.
- `git rev-parse vX.Y.Z^{}` is the merge commit on main. `git status` is clean. `git rev-parse HEAD` equals `git rev-parse origin/main`.
- `gh release view vX.Y.Z --json isPrerelease -q .isPrerelease` is `true` only for a pre-release.
- `gh release view vX.Y.Z --json body -q .body` matches the `## X.Y.Z` section of `CHANGELOG.md`.
- `package.json` and `server.json` both have `"version": "X.Y.Z"`.

## Deploy (stable only, after a go-ahead)

Pre-releases never touch production. Do not start a deploy until PapaCasper says to.

On the mail host, in `/var/www/papacasper.com/mcp`:

1. Back up that directory before changing it.
2. Fetch and check out the tag `vX.Y.Z` (a stable tag, not a pre-release).
3. `bun install`.
4. `bun run scripts/gen-discovery.ts`. That writes `openapi.json` and `.well-known/x402` into the site.
5. Restart the systemd unit `mcp-toolbelt` (port 3457).
6. Verify all of these:
   - `/mcp/health` is ok.
   - There are 39 `/mcp/pay/` paths, one per tool.
   - `POST /mcp/pay/whois_lookup` returns 402.

## If it fails

- If the first run fails tests, it has not created the release branch. Fix on the feature branch. Do not tag.
- If the release commit subject is not exactly `Release vX.Y.Z`, or its body has an attribution trailer, the script undoes that commit and stops before pushing. Commit again with only that subject.
- If the tag was pushed but `gh release create` failed: `git tag -d vX.Y.Z`, `git push origin :refs/tags/vX.Y.Z`, `gh release delete vX.Y.Z -y` if a release exists, then run `scripts/release X.Y.Z` again on main. Do not force-push main.
- If a deploy of a stable tag fails, leave the tag in place, restore the backup, and restart `mcp-toolbelt`. Do not deploy a different commit over it until PapaCasper says to.

## Notes

- Release commits and GitHub release notes get no AI attribution. The commit message is `Release vX.Y.Z` and the notes are the changelog section.
- `scripts/release` runs `bun test`. It runs `bun run typecheck` only when `package.json` already has a `typecheck` script. This playbook does not depend on that script existing.
- `openapi.json` and `.well-known/x402` are not tracked in this repo. The script skips regenerating them here. Deploy regenerates them into the site.
- Deploys always need PapaCasper's go-ahead. Pre-releases are never deployed.
