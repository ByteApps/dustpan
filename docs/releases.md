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
  `ci/sign-release.sh`, `ci/release-key.asc`, `tools/build-offline.py`, their test, and how `VERSION` is used. The `key-crypto` pair writes and reviews it, and a session merges a change to it
  only with the owner's yes to that very change.
- **Never** edit environments, secrets or rulesets, and never print or copy the signing secret.
- **The signature names version and commit** (notation `release@byteapps.com=v1.6.1 <commit>`), so an older signed file is refused
  under a new version. The fingerprint is pinned in `ci/sign-release.sh`; the README has it too, with the key of the releases up to v1.6.0.
- **The key expires on 2028-01-01.** After that `verify` refuses even older releases, until `ci/release-key.asc` has a later date.
  Renewing takes both: the new public key in `ci/release-key.asc`, and the secret with the new date, which only the owner replaces.
- **Only the signing step is given the key**, and passes it to stdin of `ci/sign-release.sh`. The file's SHA-256 comes from the build job's output,
  because any job of the run could replace the artifact.
