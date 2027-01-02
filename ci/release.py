#!/usr/bin/env python3
"""The steps of a release that talk to GitHub. ci/sign-release.sh does everything with gpg.

    python3 ci/release.py verify 1.6.1   download a draft or published release and check it (only reads)

For .github/workflows/release.yml only:
    gate         is there a new version in VERSION, and may it be released from this commit?
    gate-again   the same question again, right before signing: now "already released" is a refusal
    draft        check the signed files in dist/, make the draft release, download it again and check that

For .github/workflows/release-publish.yml only:
    publish      publish the draft that ci/approved-release names, if it holds exactly the approved page

Needs gh. A question that GitHub does not answer is a refusal.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY") or "ByteApps/dustpan"
PAGE = "dustpan-offline.html"
FILES = [PAGE, PAGE + ".asc", PAGE + ".sha256"]


def die(why: str):
    sys.exit(f"::error::{why}" if os.environ.get("GITHUB_ACTIONS") else f"release: {why}")


def gh(*args: str) -> bytes:
    r = subprocess.run(["gh", *args], capture_output=True)
    if r.returncode:
        die(f"gh {args[0]}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def api(path: str):
    return json.loads(gh("api", f"repos/{REPO}/{path}"))


def checked_version(text: str) -> str:
    if not re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", text, re.A):
        die("The version must be one line like 1.6.1")
    return text


def this_commit() -> tuple[str, str]:
    """Version and commit of this run."""
    sha = os.environ.get("GITHUB_SHA", "")
    if os.environ.get("GITHUB_REF") != "refs/heads/main" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        die("Releases are made from a commit on main only")
    return checked_version((ROOT / "VERSION").read_text(encoding="utf-8").removesuffix("\n")), sha


def must_be_on_main(sha: str) -> None:
    if api(f"compare/{sha}...main")["status"] not in ("identical", "ahead"):
        die(f"The commit {sha} is not on main")


def find_tag(tag: str) -> dict | None:
    return next((r["object"] for r in api(f"git/matching-refs/tags/{tag}") if r["ref"] == f"refs/tags/{tag}"), None)


def must_be_newest(version: str) -> None:
    def numbers(text: str) -> tuple[int, ...]:
        return tuple(int(n) for n in text.split("."))
    tags = [m[1] for r in api("git/matching-refs/tags/v")  # all of them: GitHub does not page this list
            if (m := re.fullmatch(r"refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)", r["ref"], re.A))]
    newest = max(tags, key=numbers, default=None)
    if newest and numbers(version) <= numbers(newest):
        die(f"{version} is not higher than v{newest}, which has a tag already")


def find_releases(tag: str) -> list[dict]:
    """Published ones, and drafts when the token may write."""
    found, page = [], 1
    while True:
        releases = api(f"releases?per_page=100&page={page}")
        found += [r for r in releases if r["tag_name"] == tag]
        if len(releases) < 100:
            return found
        page += 1


def notes(version: str) -> str:
    path = ROOT / "release-notes" / f"{version}.md"
    text = path.read_text(encoding="utf-8").strip() if path.is_file() else ""
    if not text:
        die(f"release-notes/{version}.md is missing or empty")
    if "{{" in text or "{%" in text:  # GitHub Pages would take it for a template, and the site would not build
        die(f"release-notes/{version}.md must not contain two opening braces, or a brace and a percent sign")
    return text


def sign_release_verify(version: str, sha: str, folder: Path) -> None:
    if subprocess.run([str(ROOT / "ci" / "sign-release.sh"), "verify", version, sha, str(folder / PAGE)]).returncode:
        die("The files must not be used: see the message above")


def gate() -> None:
    version, sha = this_commit()
    taken = bool(find_tag(f"v{version}") or find_releases(f"v{version}"))
    if taken:
        print(f"::notice::v{version} is already released; nothing to do")
    else:
        must_be_newest(version)
        notes(version)
        must_be_on_main(sha)
        print(f"release: v{version} may be made from {sha}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"new={'no' if taken else 'yes'}\n")


def must_be_free(version: str, sha: str) -> None:
    """Asked again before signing and before the draft: "Re-run failed jobs" keeps the gate's old answer."""
    tag = f"v{version}"
    if find_tag(tag) or find_releases(tag):
        die(f"The tag {tag}, or a release or draft for it, exists already. Take the next version number: "
            "one that was signed is never used again")
    must_be_newest(version)
    must_be_on_main(sha)


def gate_again() -> None:
    version, sha = this_commit()
    must_be_free(version, sha)
    print(f"release: v{version} may still be made from {sha}")


def verify(version: str) -> tuple[dict, dict[str, bytes]]:
    """The release as GitHub has it, and its files."""
    tag = f"v{version}"
    found, ref = find_releases(tag), find_tag(tag)
    if len(found) != 1:
        die(f"There must be one release or draft for {tag}, there are {len(found)}")
    release = found[0]
    if release["draft"]:
        if ref:
            die(f"{tag} is a draft, but the tag exists already")
        sha = release["target_commitish"]
    else:
        # Publishing makes a plain tag. An annotated one was made by somebody by hand.
        if not ref or ref["type"] != "commit":
            die(f"The tag {tag} is missing, or does not point straight at a commit")
        sha = ref["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        die(f"{tag} names no commit but {sha!r}")
    must_be_on_main(sha)
    if sorted(a["name"] for a in release["assets"]) != FILES:
        die(f"{tag} must have exactly these files: {', '.join(FILES)}")
    with tempfile.TemporaryDirectory() as tmp:
        for asset in release["assets"]:
            (Path(tmp) / asset["name"]).write_bytes(
                gh("api", "-H", "Accept: application/octet-stream", f"repos/{REPO}/releases/assets/{asset['id']}"))
        sign_release_verify(version, sha, Path(tmp))
        files = {name: (Path(tmp) / name).read_bytes() for name in FILES}
    print(f"release: {tag} is {'a DRAFT, not published' if release['draft'] else 'PUBLISHED'}: {release['html_url']}")
    return release, files


def facts(sha: str, page_sha256: str) -> str:
    return f"Built from commit `{sha}`. SHA-256 of `{PAGE}`: `{page_sha256}`"


def verify_section(sha: str, page_sha256: str) -> str:
    """The end of the release's text. draft() writes it, and publish() wants to find it."""
    return (f"## Verify before use\n\n{facts(sha, page_sha256)}.\n\nHow to check the signature: "
            f"https://github.com/{REPO}#verify-a-release\n")


def draft() -> None:
    version, sha = this_commit()
    tag, dist = f"v{version}", ROOT / "dist"
    must_be_free(version, sha)  # only this job's token sees drafts
    sign_release_verify(version, sha, dist)
    digest = (dist / f"{PAGE}.sha256").read_text(encoding="utf-8").split()[0]
    with tempfile.NamedTemporaryFile("w", suffix=".md", encoding="utf-8") as body:
        body.write(f"{notes(version)}\n\n{verify_section(sha, digest)}")
        body.flush()
        gh("release", "create", tag, "--repo", REPO, "--draft", "--target", sha, "--title", f"Dustpan {tag}",
           "--notes-file", body.name, *(str(dist / f) for f in FILES))
    for _ in range(10):  # GitHub's list can be a moment behind
        if find_releases(tag):
            break
        time.sleep(3)
    release, files = verify(version)
    if not release["draft"] or release["target_commitish"] != sha or any(files[f] != (dist / f).read_bytes() for f in FILES):
        die(f"What GitHub has for {tag} is not what this run made")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
        out.write(f"## Draft of {tag}\n\n{facts(sha, digest)}.\n\n{release['html_url']}\n\nNot published yet. "
                  f"Check it with `python3 ci/release.py verify {version}`.\n")


def publish() -> None:
    version, run_sha = this_commit()
    tag, path = f"v{version}", ROOT / "ci" / "approved-release"
    line = path.read_bytes().decode(errors="replace") if path.is_file() else ""
    approved = re.fullmatch(r"([0-9.]+) ([0-9a-f]{64})\n?", line, re.A)
    if not approved:
        die(f"ci/approved-release must be one line: <version> <SHA-256 of {PAGE}>")
    if approved[1] != version:
        die(f"ci/approved-release names {approved[1]}, but VERSION is {version}")
    release, files = verify(version)
    if hashlib.sha256(files[PAGE]).hexdigest() != approved[2]:
        die(f"The {PAGE} of {tag} is not the approved one")
    if not release["draft"]:
        print(f"::notice::{tag} is already published; nothing was changed")
        return
    if release["target_commitish"] == run_sha:
        die(f"{tag} was built from the commit that approves it, so nobody saw the draft before")
    if release["prerelease"]:
        die(f"{tag} is marked as a pre-release")
    text = (release["body"] or "").replace("\r\n", "\n")
    if verify_section(release["target_commitish"], approved[2]).strip() not in text:
        die(f'The text of {tag} lacks the section "Verify before use" with this commit and SHA-256')
    must_be_newest(version)
    # Last, because an old run can be started again after the approval was taken back.
    if gh("api", "-H", "Accept: application/vnd.github.raw+json",
          f"repos/{REPO}/contents/ci/approved-release?ref=main") != line.encode():
        die("ci/approved-release on main is not the one of this run")
    state = f"GitHub did not confirm the publishing of {tag}, so it may be PUBLISHED or not"
    try:
        answer = json.loads(gh("api", "-X", "PATCH", f"repos/{REPO}/releases/{release['id']}",
                               "-F", "draft=false", "-f", "make_latest=true"))
        if answer["draft"] is not False:
            die("its answer does not say that the release is published")
        state = f"{tag} WAS PUBLISHED, but the check afterwards failed"
        for _ in range(10):  # GitHub's lists can be a moment behind
            if find_tag(tag) and any(not r["draft"] for r in find_releases(tag)):
                break
            time.sleep(3)
        # The signature names the commit: with the same files, the tag is at the commit that the draft named.
        after, files_after = verify(version)
        if after["draft"] or files_after != files:
            die("it is still a draft, or its files are not those that were checked before")
    except (Exception, SystemExit) as e:
        die(f"{state}. Look at it now, and run: python3 ci/release.py verify {version}. "
            f"The reason: {str(e).removeprefix('::error::')}")
    print(f"::notice::Published: {after['html_url']}")


if __name__ == "__main__":
    if sys.argv[1:] == ["gate"]:
        gate()
    elif sys.argv[1:] == ["gate-again"]:
        gate_again()
    elif sys.argv[1:] == ["draft"]:
        draft()
    elif sys.argv[1:] == ["publish"]:
        publish()
    elif len(sys.argv) == 3 and sys.argv[1] == "verify":
        verify(checked_version(sys.argv[2].removeprefix("v")))
    else:
        sys.exit(__doc__)
