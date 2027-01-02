# Releases

## Releases

`.github/workflows/release.yml` builds, tests, signs and drafts a release when a merge to `main` changes `VERSION`. The owner decided
that GitHub signs, with a key that only `main` can use (environment `release`). A session can merge and is an administrator, so an
approval click would protect nothing: the protections are `main` only, the visible history, and these rules.

1. The owner asked for a release. Then a pull request changes only `VERSION` (one line, like 1.6.1) and adds
   `release-notes/<version>.md`. No template braces in that file: GitHub Pages builds the site with Jekyll and would fail.
2. Merge it. The run ends with a **draft**. Failed: running it again from the Actions page repeats the same commit, so that helps
   only when the code was not at fault. Otherwise fix it, then merge a new change of `VERSION`.
   **A version that was ever signed is never used again**: after a deleted draft, or a failure after the signing step, take the next number.
   The run refuses a version that is not higher than every `v<version>` tag. If the version itself is released, it is green and does nothing.
3. `python3 ci/release.py verify <version>`, from an up-to-date `main`. It checks key, version, commit, files and checksum.
4. Ask the owner before publishing. Afterwards run the same command again: it must say PUBLISHED, and now compares the tag too.

- **Release code is key code**: everything under `.github/workflows/` (any workflow on `main` can ask for the key), `ci/release.py`,
  `ci/sign-release.sh`, `ci/release-key.asc`, `tools/build-offline.py`, the review gate (`ci/review*`, `ci/*claude-code*`), their tests, and how `VERSION` is used. The `key-crypto` pair writes and reviews it, and a session merges a change to it
  only with the owner's yes to that very change.
- **Never** edit environments, secrets or rulesets, and never print or copy the signing secret.
- **The signature names version and commit** (notation `release@byteapps.com=v1.6.1 <commit>`), so an older signed file is refused
  under a new version. The fingerprint is pinned in `ci/sign-release.sh`; the README has it too, with the key of the releases up to v1.6.0.
- **The key expires on 2028-01-01.** After that `verify` refuses even older releases, until `ci/release-key.asc` has a later date.
  Renewing takes both: the new public key in `ci/release-key.asc`, and the secret with the new date, which only the owner replaces.
- **Only the signing step is given the key**, and passes it to stdin of `ci/sign-release.sh`. The file's SHA-256 comes from the build job's output,
  because any job of the run could replace the artifact.
- **A merge may publish a release** (the owner's decision, 2027-01-02). `.github/workflows/release-publish.yml` may have `contents: write` in
  its one job, to publish an existing draft after a merged change of `ci/approved-release`, without a click or an environment that asks the owner.
  The owner knows that GitHub cannot check who approved: whoever can merge can publish. What stands against misuse:
  the workflow publishes only the signed draft of `VERSION` whose checksum the line names, and a session writes that line only after the owner's yes
  to that very version. The permission is for this workflow and this purpose only. It does not cover making, changing or deleting
  another release, nor any other workflow; each of those needs a decision of its own.

## Review gate

`.github/workflows/review.yml` is the check "Claude review". On every push to a pull request a fresh Claude reads the change against `CLAUDE.md`
and `docs/`. It is green only after a complete, well-formed answer without a must-fix finding. Red is also: no token, an API error, a usage
limit, a timeout, an unreadable answer, a draft, a fork, and an author or a pusher who is not in `ALLOWED` in `ci/review.py`.
The findings are in the log and the summary of the run; it posts no comments. It is one reviewer more: the `key-crypto-reviewer` and the
`design-reviewer` are still needed where `CLAUDE.md` asks for them.

- **Everything that judges comes from `main`** (`pull_request_target`): workflow, `ci/review.py`, `ci/review-brief.md`, rules. So a change to
  the gate is judged by the old gate, and works only after its merge.
- **The pull request is data.** `ci/review.py collect` writes its files down under other names where a tool could take them for settings, links as
  plain text. Never check it out, run or install it in that workflow: a secret is near.
- **Only the last step is given the token.** `--restricted` confines Claude's reading tools to the workspace;
  without it and the two settings against file mentions, "@/some/file" in a diff is opened. `exec` in `review.yml` leaves no shell with the
  token, and `ci/review.py` closes its own process, so that no other can read its environment or memory in `/proc`. Claude gets the token through a
  pipe: it is in the memory of its process, not in its environment. And the output is searched for the token before it is shown.
  GitHub's own `Runner.Worker` runs as the same user and keeps the job's secrets in its memory, which we cannot close: there only
  `--restricted` and the program's refusal to read `/proc` stand before it.
- **No `if` on the job and no skipping**: GitHub counts a skipped check as passed. There is no run for a new title or a new base branch: a pull
  request that is moved to `main` has no check, and stays blocked until the next push.
- **Another workflow can have a job of the same name**, in a pull request too. Look at every change under `.github/workflows/` before a merge.
- **Always red, without an exception in the code**: a diff above the limit (an update of `vendor/` can be), a file that is neither text nor a picture,
  a submodule that is added or removed, and a repair of a broken gate. **Only the owner may bypass the check, and only for exactly these
  cases. A session never does**, also when it could.
- **A new version of Claude Code**: change `VER` in `ci/get-claude-code.sh` and the file `ci/claude-code-<version>-linux-x64.sha256` together. Make the pin
  from a file whose SHA-512 is npm's `dist.integrity` (done for 2.1.358). Read its `--help` for the flags in `command()`. The suite `review-gate`
  must be green with the real program (`REVIEW_GATE_CLAUDE`, on GitHub always): it tries to read outside the workspace.
  If npm no longer serves the pinned file, `ci.yml` is red and a release stops before signing: a new version is the remedy.
- **The token** is the secret `CLAUDE_CODE_OAUTH_TOKEN` of the environment `review`, which only `main` can use, so that a workflow in a pull request
  cannot ask for it. Only the owner makes and replaces it, with `claude setup-token`.

- **GitHub blocks `pull_request_target` on public repositories** unless a policy allows it (Settings, Actions, Policies). Without one the run ends as
  `startup_failure`, with no job and no log, and cannot be run again. The owner made a policy for `.github/workflows/review.yml` only. A policy
  for all workflows could stop CI and releases.

**Measured on GitHub** (2027-01-01, #50 and #51): without the policy the run does not start. With it, a draft was red within seconds and never reached
Claude. Ready for review, a planted `alert()` was found as a must-fix, with the right rule, in 17 seconds. The check is attached to the head
commit. Pull requests and later pushes of a cloud session carry the owner's account (#50, #52). The download works on the runner, and the real answer has the expected fields.

**Not yet measured**, replace this list by what later runs show:

1. whether the environment `review` keeps out a workflow that a pull request brings along. GitHub lists the run's deployment under the pull
   request's branch, so look at the environment's rule itself: only `main`;
2. whether the check can be made required;
3. whether the runner refuses to let another process of the same user read the memory of `Runner.Worker`.

The check becomes required only after one green and one red run with the real token.
