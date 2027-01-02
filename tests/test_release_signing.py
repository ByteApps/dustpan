#!/usr/bin/env python3
"""ci/sign-release.sh, ci/release.py, the workflows release.yml and release-publish.yml, and the README's verify command.

The keys are made here, for this run only, in keyrings of their own. GitHub is a fake `gh`. The scripts run from a
copy of the repository's files in which only the pinned fingerprint and the public key are replaced.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from _suite_exit import finish as suite_finish, missing_prerequisite

try:
    import yaml
except ImportError:
    missing_prerequisite("PyYAML (pip install PyYAML)")

ROOT = Path(__file__).resolve().parent.parent
PIN = "DBCD295B174628A6E07601224D1336EAA15448AB"
OWNER = "4126D4976F437302AD9CAE452682D314DF5F6579"
SHA, OTHER_SHA = "ab" * 20, "cd" * 20
PAGE = "dustpan-offline.html"
VERSION = "1.10.10"  # so long that gpg splits the notation over two lines
TOOLS = ["bash", "gpg", "gpgconf", "base64", "shasum", "awk", "mktemp", "rm", "cat", "cut", "dirname", "basename", "sleep"]

_pass = _fail = 0
_failures: list[str] = []


def test(name, cond, detail=""):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f"  ✓ {name}")
    else:
        _fail += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))
        _failures.append(name)


def run(cmd, env, stdin="", cwd=ROOT):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, input=stdin, text=True, capture_output=True, timeout=60)


class Key:
    def __init__(self, base: Path, name: str, env: dict, expires="never", at=(), uid=""):
        self.home = base / name
        self.home.mkdir(mode=0o700)
        self.env = {**env, "GNUPGHOME": str(self.home)}
        gpg = ["gpg", "--batch", "--quiet", *at, "--pinentry-mode", "loopback", "--passphrase", ""]
        made = run([*gpg, "--quick-generate-key", uid or f"throwaway {name}", "ed25519", "sign", expires], self.env)
        if made.returncode:
            raise SystemExit(f"gpg made no key: {made.stderr}")
        listed = run(["gpg", "--batch", "--with-colons", "--list-keys"], self.env).stdout
        self.fpr = re.search(r"^fpr:+([0-9A-F]{40}):", listed, re.M).group(1)
        raw = subprocess.run([*gpg, "--export-secret-keys", self.fpr], env=self.env, capture_output=True).stdout
        self.secret = base64.b64encode(raw).decode()
        self.public = run(["gpg", "--batch", "--armor", "--export", self.fpr], self.env).stdout

    def revoke(self):
        """With the certificate that gpg made beside the key. Its first line has a colon in front, against accidents."""
        text = (self.home / f"openpgp-revocs.d/{self.fpr}.rev").read_text().replace(":-----BEGIN", "-----BEGIN")
        r = run(["gpg", "--batch", "--quiet", "--import"], self.env, text)
        if r.returncode:
            raise SystemExit(f"gpg did not revoke: {r.stderr}")
        self.public = run(["gpg", "--batch", "--armor", "--export", self.fpr], self.env).stdout

    def sign(self, page: Path, says: str, at=()):
        """A signature that the script would not make."""
        r = run(["gpg", "--batch", "--yes", "--quiet", *at, "--armor", "--set-notation", f"release@byteapps.com={says}",
                 "--output", f"{page}.asc", "--detach-sign", page], self.env)
        if r.returncode:
            raise SystemExit(f"gpg did not sign: {r.stderr}")


def sign_twice(page: Path, env: dict, *keys: Key):
    """One .asc with a signature by each key."""
    asc, parts = Path(f"{page}.asc"), []
    for key in keys:
        key.sign(page, f"v{VERSION} {SHA}")
        parts.append(subprocess.run(["gpg", "--batch", "--dearmor"], input=asc.read_bytes(), env=env, capture_output=True).stdout)
    asc.write_bytes(b"".join(parts))


def tree(base: Path, name: str, key: Key) -> Path:
    """The repository's own scripts, for this key."""
    root = base / name
    for folder in ("ci", "dist", "release-notes"):
        (root / folder).mkdir(parents=True)
    script = (ROOT / "ci/sign-release.sh").read_text()
    assert script.count(PIN) == 1
    (root / "ci/sign-release.sh").write_text(script.replace(PIN, key.fpr))
    (root / "ci/sign-release.sh").chmod(0o755)
    shutil.copy(ROOT / "ci/release.py", root / "ci")
    (root / "ci/release-key.asc").write_text(key.public)
    (root / "VERSION").write_text(f"{VERSION}\n")
    (root / f"release-notes/{VERSION}.md").write_text("What is new\n")
    fresh(root)
    return root


def fresh(root: Path, text="<html>release</html>\n") -> str:
    page = root / "dist" / PAGE
    page.write_text(text)
    digest = hashlib.sha256(text.encode()).hexdigest()
    Path(f"{page}.sha256").write_text(f"{digest}  {PAGE}\n")
    Path(f"{page}.asc").unlink(missing_ok=True)
    return digest


def workflow_step(job: str, name: str) -> dict:
    flow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    return next(s for s in flow["jobs"][job]["steps"] if s.get("name") == name)


def signing(base: Path, env: dict, a: Key, b: Key):
    print("\nSigning: the step of release.yml itself")
    root = tree(base, "sign", a)
    asc = root / "dist" / f"{PAGE}.asc"
    # Every program the step starts leaves its environment, its arguments and the state of its keyring here.
    shims, seen = base / "shims", base / "seen"
    shims.mkdir()
    seen.mkdir()
    for tool in TOOLS:
        real = shutil.which(tool, path=env["PATH"])
        shim = shims / tool
        shim.write_text(f"""#!/bin/sh
{{ echo "TOOL={tool}"; echo "ARGS=$*"; /usr/bin/env; [ -z "$GNUPGHOME" ] || echo "MODE=$(/bin/ls -ld "$GNUPGHOME")"; }} > "{seen}/$$.{tool}"
exec {shlex.quote(real)} "$@"
""")
        shim.chmod(0o755)
    step = workflow_step("sign", "Sign")
    output = []

    def sign(secret, sha256, version=VERSION):
        (root / "VERSION").write_text(f"{version}\n")
        # As GitHub runs "shell: bash".
        r = run(["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                {**env, "PATH": f"{shims}{os.pathsep}{env['PATH']}", "GITHUB_SHA": SHA, "SHA256": sha256,
                 "RELEASE_SIGNING_KEY": secret}, cwd=root)
        output.append(r.stdout + r.stderr)
        return r

    def verify(version=VERSION, sha=SHA):
        return run(["ci/sign-release.sh", "verify", version, sha, f"dist/{PAGE}"], env, cwd=root)

    test("the step gets the key and the build's own SHA-256, and nothing else",
         step["env"] == {"RELEASE_SIGNING_KEY": "${{ secrets.RELEASE_SIGNING_KEY }}",
                         "SHA256": "${{ needs.build.outputs.sha256 }}"} and step["shell"] == "bash", str(step["env"]))
    digest = fresh(root)
    r = sign(a.secret, digest)
    test("the pinned key signs", r.returncode == 0 and asc.is_file(), r.stderr)
    r = verify()
    test("its signature verifies, for this version and commit", r.returncode == 0 and SHA in r.stdout, r.stderr)
    r = run(["gpg", "--batch", "--verify", asc, root / "dist" / PAGE], a.env)
    test("plain gpg --verify accepts it", r.returncode == 0 and "Good signature" in r.stderr, r.stderr)

    records = [f.read_text() for f in seen.iterdir()]
    called = {re.search("^TOOL=(.*)", r, re.M).group(1) for r in records}
    test("the records cover bash, cat and gpg", {"bash", "cat", "gpg", "gpgconf", "base64"} <= called, str(called))
    test("no program gets the key in its environment or arguments",
         not any(a.secret[:40] in r or "RELEASE_SIGNING_KEY" in r for r in records),
         str([r.split("\n")[0] for r in records if "RELEASE_SIGNING_KEY" in r]))
    test("gpg is told the full fingerprint of the key to sign with", any(f"--local-user {a.fpr}! " in r for r in records))
    modes = re.findall("^MODE=(.*)", "\n".join(records), re.M)
    test("the keyring is for its owner only", modes and all(m.startswith("drwx------") for m in modes), str(modes[:1]))

    print("\nSigning: what it refuses")

    def refused(name, r, reason):
        test(name, r.returncode != 0 and reason in r.stderr and not asc.exists(), r.stdout + r.stderr)

    asc.write_text("old")
    refused("another secret key", sign(b.secret, digest), "not the key")
    both = base64.b64encode(base64.b64decode(a.secret) + base64.b64decode(b.secret)).decode()
    refused("a second secret key beside the pinned one", sign(both, digest), "not the key")
    refused("an empty secret", sign("", digest), "no usable key")
    refused("a secret that is no base64", sign("-----BEGIN", digest), "no usable key")
    refused("a file that the build job did not make", sign(a.secret, "0" * 64), "not the file that was built")
    refused("no SHA-256 from the build job", sign(a.secret, ""), "not the file that was built")
    for bad in ("v1.6.1", "1.6", "01.6.1", "1.6.1\n2.0.0", "1.6.1;id", "1.6.1 x", ""):
        refused(f"version {bad!r}", sign(a.secret, digest, bad), "must look like")

    homes = set(re.findall("^GNUPGHOME=(.*)", "\n".join(f.read_text() for f in seen.iterdir()), re.M))
    test("no keyring is left, also after a refusal", len(homes) >= 5 and not any(os.path.exists(h) for h in homes), str(homes))
    ps = subprocess.run(["ps", "-axww", "-o", "command"], text=True, capture_output=True)
    test("no gpg agent is left running", ps.returncode == 0 and not any(h in ps.stdout for h in homes), ps.stderr)
    test("the key is never in the output", len(a.secret) > 100
         and not any(k.secret[i:i + 30] in o for k in (a, b) for i in range(0, 90, 30) for o in output))
    test("the script never traces its commands", not re.search(r"^\s*set -\w*x|bash.*-x", (ROOT / "ci/sign-release.sh").read_text(), re.M))

    print("\nVerifying: what it refuses")
    page = root / "dist" / PAGE

    def not_verified(name, reason, **kw):
        r = verify(**kw)
        test(name, r.returncode != 0 and reason in r.stderr, r.stdout + r.stderr)

    digest = fresh(root)
    sign(a.secret, digest)
    not_verified("an older validly signed file under a new version", "not for v1.10.11", version="1.10.11")
    not_verified("the same version from another commit", "the signature is not for", sha=OTHER_SHA)
    good, signature = page.read_text(), asc.read_text()
    fresh(root, good.replace("release", "changed"))
    asc.write_text(signature)
    not_verified("a changed file, even with a matching .sha256", "signature is not valid")
    fresh(root)
    not_verified("no signature", "signature is not valid")
    asc.write_text(signature)
    Path(f"{page}.sha256").write_text(f"{'0' * 64}  {PAGE}\n")
    not_verified("a wrong .sha256", ".sha256 does not match")
    fresh(root)

    a.sign(page, f"v{VERSION} {SHA} and more")
    not_verified("more text in the notation", "the signature is not for")
    # Signatures of the wrong key are good ones here, because its public key is in the file too.
    public = root / "ci/release-key.asc"
    public.write_text(a.public + b.public)
    b.sign(page, f"v{VERSION} {SHA}")
    not_verified("a good signature by another key, whose name claims to be the pinned one", "not signed by")
    sign_twice(page, a.env, b, a)
    not_verified("two signatures, one of them by the pinned key", "not signed by")

    past = ("--faked-system-time", "20200101T000000")
    old = Key(base, "old", env, expires="1m", at=past)
    root = tree(base, "expired", old)
    page = root / "dist" / PAGE
    old.sign(page, f"v{VERSION} {SHA}", at=past)
    r = run(["gpg", "--batch", "--status-fd", "1", "--verify", f"{page}.asc", page], old.env)
    test("(gpg itself accepts the expired key's signature)", r.returncode == 0 and "EXPKEYSIG" in r.stdout, r.stdout)
    not_verified("an expired key", "not signed by")

    gone = Key(base, "gone", env)
    root = tree(base, "revoked", gone)
    page = root / "dist" / PAGE
    gone.sign(page, f"v{VERSION} {SHA}")
    r = verify()
    test("(the key is good before it is revoked)", r.returncode == 0, r.stderr)
    gone.revoke()
    (root / "ci/release-key.asc").write_text(gone.public)
    r = run(["gpg", "--batch", "--status-fd", "1", "--verify", f"{page}.asc", page], gone.env)
    test("(gpg itself accepts the revoked key's signature)", r.returncode == 0 and "REVKEYSIG" in r.stdout
         and f"VALIDSIG {gone.fpr}" in r.stdout, r.stdout)
    not_verified("a revoked key", "not signed by")
    return old, gone


FAKE_GH = r'''#!/usr/bin/env python3
import json, os, re, sys
state_path = os.environ["FAKE_GH"]
state = json.load(open(state_path))
args = sys.argv[1:]
state["calls"].append(args)
def save(): json.dump(state, open(state_path, "w"))
save()
if not os.environ.get("GH_TOKEN"): sys.exit("gh: no token")
if state["down"] and state["down"] in " ".join(args): sys.exit("gh: HTTP 502")
if args[:2] == ["release", "create"]:
    opt = lambda name: args[args.index(name) + 1]
    assets = []
    for path in args[-3:]:
        data = open(path, "rb").read()
        if state["tamper"] and path.endswith(state["tamper"]): data += b"x"
        state["blobs"].append(data.hex())
        assets.append({"id": len(state["blobs"]) - 1, "name": os.path.basename(path)})
    state["releases"].append({"id": 4711, "prerelease": False, "tag_name": args[2], "draft": "--draft" in args, "target_commitish": opt("--target"),
                              "html_url": "https://example/draft", "assets": assets, "body": open(opt("--notes-file")).read()})
    save()
    sys.exit(0)
if args[0] != "api": sys.exit("gh: unexpected " + str(args))
patch = args[1:3] == ["-X", "PATCH"]
path = args[3] if patch else args[-1]
m = re.fullmatch(r"repos/o/r/(.*)", path)
if not m: sys.exit("gh: wrong repository " + path)
path = m.group(1)
if patch:  # publishing makes the tag
    if args[4:] != ["-F", "draft=false", "-f", "make_latest=true"]: sys.exit("gh: unexpected " + str(args))
    release = next(r for r in state["releases"] if path == f"releases/{r.get('id')}")
    release["draft"] = False
    state["tags"][release["tag_name"]] = {"type": "commit", "sha": release["target_commitish"]}
    state.update(state["on_publish"])
    save()
    print(json.dumps({**release, **state["answer"]}))
elif path == "contents/ci/approved-release?ref=main":
    if "Accept: application/vnd.github.raw+json" not in args: sys.exit("gh: no Accept header")
    if state.get("approval") is None: sys.exit("gh: Not Found (HTTP 404)")
    sys.stdout.buffer.write(state["approval"].encode())
elif m := re.fullmatch(r"releases/assets/(\d+)", path):
    if "Accept: application/octet-stream" not in args: sys.exit("gh: no Accept header")
    sys.stdout.buffer.write(bytes.fromhex(state["blobs"][int(m.group(1))]))
elif m := re.fullmatch(r"git/matching-refs/tags/(.*)", path):  # by prefix, as GitHub does
    shown = {} if state["tags_behind"] else state["tags"]
    state["tags_behind"] = max(0, state["tags_behind"] - 1)
    save()
    print(json.dumps([{"ref": "refs/tags/" + t, "object": o} for t, o in shown.items() if t.startswith(m.group(1))]))
elif m := re.fullmatch(r"releases\?per_page=100&page=(\d+)", path):
    shown = [r for r in state["releases"] if state["writer"] or not r["draft"]]
    page = int(m.group(1))
    if state["behind"]:  # the list still shows what was published as a draft
        shown = [{**r, "draft": True} for r in shown]
        if len(shown) < 100 * page:  # the last page
            state["behind"] -= 1
            save()
    print(json.dumps(shown[100 * (page - 1):100 * page]))
elif m := re.fullmatch(r"compare/([0-9a-f]{40})\.\.\.main", path):
    print(json.dumps({"status": state["compare"]}))
else: sys.exit("gh: unexpected " + path)
'''


def releasing(base: Path, env: dict, a: Key):
    print("\nThe gate, the draft and the check of a release")
    (base / "bin").mkdir()
    gh = base / "bin/gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    (base / "bin/sitecustomize.py").write_text("import time\ntime.sleep = lambda seconds: None\n")  # Python loads it at its start
    root = tree(base, "release", a)
    state_path, out_path = base / "state.json", base / "out"
    tag = f"v{VERSION}"
    clean = {"tags": {}, "releases": [], "blobs": [], "calls": [], "compare": "identical", "writer": True, "down": "", "tamper": "",
             "on_publish": {}, "behind": 0, "tags_behind": 0, "answer": {}}
    old = [{"tag_name": f"v0.0.{n}", "draft": False} for n in range(100)]  # the first page is full

    def state():
        return json.loads(state_path.read_text())

    def ask(*args, keep=False, state_changes=None, **more):
        state_path.write_text(json.dumps({**(state() if keep else clean), **(state_changes or {})}))
        out_path.write_text("")
        r = run([sys.executable, "ci/release.py", *args],
                {**env, "PATH": f"{base / 'bin'}{os.pathsep}{env['PATH']}", "FAKE_GH": str(state_path), "PYTHONPATH": str(base / "bin"), "GH_TOKEN": "t",
                 "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main",
                 "GITHUB_OUTPUT": str(out_path), "GITHUB_STEP_SUMMARY": str(out_path), **more}, cwd=root)
        r.said, r.out = r.stdout + r.stderr, out_path.read_text()
        return r

    def refused(name, reason, *args, **kw):
        r = ask(*args, **kw)
        test(name, r.returncode != 0 and reason in r.said and "Traceback" not in r.said and "new=yes" not in r.out
             and not (args == ("draft",) and not kw.get("state_changes", {}).get("tamper")
                      and any(c[:2] == ["release", "create"] for c in state()["calls"])), r.said)

    reader = {"writer": False}
    commit = {"type": "commit", "sha": SHA}
    lower = dict.fromkeys(("v0.99.99", "v1.9.99", "v1.10.9", tag + "-x", "v9", "v9.9.9-x", "very"), commit)
    r = ask("gate", state_changes={**reader, "tags": lower, "releases": old, "compare": "ahead"})
    test("gate: a version higher than every tag passes, compared as numbers", r.returncode == 0 and r.out == "new=yes\n", r.said)
    r = ask("gate", state_changes=reader)
    test("gate: the first version of all passes", r.returncode == 0 and r.out == "new=yes\n", r.said)
    for higher in ("v1.10.11", "v1.10.100", "v1.11.0", "v2.0.0"):
        refused(f"gate: lower than {higher}", f"not higher than {higher}", "gate", state_changes={"tags": {**lower, higher: commit, "v1.2.3": commit}})
    for name, changes in (("tag", {"tags": {tag: commit}}), ("tag below a newer one", {"tags": {tag: commit, "v2.0.0": commit}}), ("release", {"releases": [*old, {"tag_name": tag, "draft": False}]})):
        r = ask("gate", state_changes={**reader, **changes})
        test(f"gate: an existing {name} ends green, and nothing is released",
             r.returncode == 0 and r.out == "new=no\n" and "::notice::" in r.said and "already released" in r.said, r.said)
    refused("gate: another branch", "on main only", "gate", GITHUB_REF="refs/heads/agent/x")
    refused("gate: a commit that is not on main", "is not on main", "gate", state_changes={"compare": "diverged"})
    refused("gate: a commit ahead of main", "is not on main", "gate", state_changes={"compare": "behind"})
    for part in ("matching-refs", "releases?", "compare"):
        refused(f"gate: no answer about {part}", "HTTP 502", "gate", state_changes={"down": part})
    for bad in ("v1.6.1\n", "1.6\n", "1.6.1\n\n", "1.6.1\n2.0.0\n", "1.6.1 \n", ""):
        (root / "VERSION").write_text(bad)
        refused(f"gate: VERSION {bad!r}", "one line like", "gate")
    (root / "VERSION").write_text(f"{VERSION}\n")
    notes = root / f"release-notes/{VERSION}.md"
    for text, reason in (("", "missing or empty"), ("a {{ b", "braces"), ("a {% b", "braces")):
        notes.write_text(text)
        refused(f"gate: notes {text!r}", reason, "gate")
    notes.unlink()
    refused("gate: no notes", "missing or empty", "gate")
    notes.write_text("What is new\n")

    r = ask("gate-again", state_changes={**reader, "tags": lower, "releases": old, "compare": "ahead"})
    test("gate-again: a version that is still free and the newest passes", r.returncode == 0, r.said)

    page = root / "dist" / PAGE
    a.sign(page, f"v{VERSION} {SHA}")
    for step in ("gate-again", "draft"):
        for what, changes in (("tag", {"tags": {tag: commit}}), ("release", {"releases": [*old, {"tag_name": tag, "draft": False}]})):
            refused(f"{step}: the {what} exists by now", "Take the next version number", step, state_changes={**reader, **changes})
        refused(f"{step}: a newer version was released meanwhile", "not higher than v1.10.11", step,
                state_changes={**reader, "tags": {**lower, "v1.10.11": commit}})
        refused(f"{step}: the commit is no longer on main", "is not on main", step, state_changes={**reader, "compare": "diverged"})
        for part in ("matching-refs", "releases?", "compare"):
            refused(f"{step}: no answer about {part}", "HTTP 502", step, state_changes={**reader, "down": part})
    refused("gate-again: another branch", "on main only", "gate-again", GITHUB_REF="refs/heads/agent/x")
    r = ask("draft")
    made = state()["releases"]
    test("draft: made as a draft, from the full commit, with three files", r.returncode == 0 and len(made) == 1 and made[0]["draft"]
         and made[0]["target_commitish"] == SHA and made[0]["tag_name"] == tag and len(made[0]["assets"]) == 3, r.said)
    digest = hashlib.sha256(page.read_bytes()).hexdigest()
    test("draft: notes and summary name commit and SHA-256", len(made) == 1 and "What is new" in made[0]["body"]
         and all(t in made[0]["body"] and t in r.out for t in (SHA, digest)) and tag in r.out, r.out)
    drafted = {**state(), "calls": []}
    refused("draft: an existing draft", "Take the next version number", "draft", state_changes={"releases": [{"tag_name": tag, "draft": True}]})
    refused("draft: another branch", "on main only", "draft", GITHUB_REF="refs/heads/agent/x")
    for end in (".html", ".asc", ".sha256"):
        refused(f"draft: GitHub returns another {end}", "", "draft", state_changes={"tamper": end})
    a.sign(page, f"v{VERSION} {OTHER_SHA}")
    refused("draft: files signed for another commit", "the signature is not for", "draft")
    a.sign(page, f"v1.10.9 {SHA}")
    refused("draft: files signed for an older version", "the signature is not for", "draft")

    r = ask("verify", VERSION, state_changes=drafted)
    test("verify: a draft", r.returncode == 0 and "DRAFT" in r.said and "PUBLISHED" not in r.said, r.said)
    public = {**drafted, "tags": {tag: commit}, "releases": [{**drafted["releases"][0], "draft": False}]}
    r = ask("verify", tag, state_changes=public)
    test("verify: a published release", r.returncode == 0 and "PUBLISHED" in r.said, r.said)
    test("verify: changes nothing", all(c[0] == "api" and c[1] in ("-H", c[-1]) for c in state()["calls"]), str(state()["calls"]))
    refused("verify: the tag points at another commit", "the signature is not for", "verify", VERSION,
            state_changes={**public, "tags": {tag: {"type": "commit", "sha": OTHER_SHA}}})
    refused("verify: an annotated tag", "straight at a commit", "verify", VERSION,
            state_changes={**public, "tags": {tag: {"type": "tag", "sha": SHA}}})
    refused("verify: published without a tag", "straight at a commit", "verify", VERSION, state_changes={**public, "tags": {}})
    refused("verify: a draft whose tag exists", "the tag exists already", "verify", VERSION, state_changes={**drafted, "tags": {tag: commit}})
    refused("verify: a commit that is not on main", "is not on main", "verify", VERSION, state_changes={**public, "compare": "diverged"})
    refused("verify: a draft of a branch", "names no commit", "verify", VERSION,
            state_changes={**drafted, "releases": [{**drafted["releases"][0], "target_commitish": "main"}]})
    refused("verify: two drafts", "there are 2", "verify", VERSION, state_changes={**drafted, "releases": drafted["releases"] * 2})
    refused("verify: no release", "there are 0", "verify", VERSION)
    extra = {**drafted["releases"][0], "assets": [*drafted["releases"][0]["assets"], {"id": 0, "name": "more.exe"}]}
    refused("verify: one file too many", "exactly these files", "verify", VERSION, state_changes={**drafted, "releases": [extra]})
    newer = {**public, "tags": {"v2.0.0": commit}, "releases": [{**public["releases"][0], "tag_name": "v2.0.0"}]}
    refused("verify: older signed files under a new version", "the signature is not for v2.0.0", "verify", "2.0.0", state_changes=newer)

    print("\nPublishing the approved draft")
    approval = root / "ci/approved-release"
    line = f"{VERSION} {digest}\n"
    drafted = {**drafted, "releases": [*old, *drafted["releases"]], "tags": lower}  # lower versions are out
    published = {**public, "releases": [*old, *public["releases"]], "tags": {**lower, tag: commit}}
    later = {"GITHUB_SHA": OTHER_SHA}  # the merge of the approval comes after the commit that was built

    def patches():
        return [c for c in state()["calls"] if c[0] != "api" or any(x in " ".join(c) for x in ("-X", "-F", "-f", "--method", "--input"))]

    def publish(text=line, **kw):
        approval.unlink(missing_ok=True)
        if text is not None:
            approval.write_bytes(text.encode())
        kw["state_changes"] = {"approval": text, **kw["state_changes"]}  # main has the same, unless a test says otherwise
        return ask("publish", **{**later, **kw})

    def not_published(name, reason, text=line, changes=None, **kw):
        r = publish(text, state_changes={**drafted, **(changes or {})}, **kw)
        test(f"publish refuses {name}", r.returncode != 0 and reason in r.said and "Traceback" not in r.said
             and "PUBLISHED, but" not in r.said and not patches(), r.said)

    for text, name in ((line, "the approved draft"), (line.rstrip(), "also without a newline at the end")):
        r = publish(text, state_changes=drafted)
        now = state()
        test(f"publish: {name}", r.returncode == 0 and "::notice::Published" in r.said and "DRAFT" in r.said and "PUBLISHED" in r.said
             and now["tags"].get(tag) == commit and not now["releases"][-1]["draft"], r.said)
        test("publish: one change, of exactly this release", patches() ==
             [["api", "-X", "PATCH", "repos/o/r/releases/4711", "-F", "draft=false", "-f", "make_latest=true"]], str(patches()))
    test("publish: downloads all files again afterwards", sum("releases/assets/" in c[-1] for c in now["calls"]) == 6)
    for behind in ("behind", "tags_behind"):
        r = publish(state_changes={**drafted, "on_publish": {behind: 2}})
        test(f"publish: GitHub's list of {'tags' if 'tags' in behind else 'releases'} may be a moment behind", r.returncode == 0
             and "::notice::Published" in r.said and state()[behind] == 0, r.said)
    for name, tags in (("", {}), (", also below a newer version", {"v2.0.0": commit})):
        r = publish(state_changes={**published, "tags": {**published["tags"], **tags}})
        test(f"publish: already published ends green, and nothing is changed{name}", r.returncode == 0
             and "::notice::" in r.said and "already published" in r.said and not patches(), r.said)

    not_published("when there is no approval", "must be one line", None)
    for bad in ("", "\n", VERSION, f"{digest} {VERSION}\n", f"v{line}", f" {line}", f"{line}\n", line * 2, f"{VERSION}  {digest}\n",
                f"{VERSION} {digest.upper()}\n", f"{VERSION} {digest[:-1]}\n", f"{VERSION} {digest} \n", f"{VERSION} {digest}\r\n",
                f"# yes\n{line}"):
        not_published(f"the approval {bad.replace(digest, '<sha>')!r}", "must be one line", bad)
    for other in ("1.10.9", "1.10.11", "1.10.010", "1.10"):
        not_published(f"an approval of {other}", f"names {other}, but VERSION is {VERSION}", f"{other} {digest}\n")
    not_published("another SHA-256", "is not the approved one", f"{VERSION} {'0' * 64}\n")
    not_published("a published release with another SHA-256", "is not the approved one", f"{VERSION} {'0' * 64}\n", published)
    not_published("another branch", "on main only", GITHUB_REF="refs/heads/agent/x")
    mine = drafted["releases"][-1]
    for name, reason, release in (
            ("a file too many", "exactly these files", {"assets": [*mine["assets"], {"id": 0, "name": "more.exe"}]}),
            ("a missing file", "exactly these files", {"assets": mine["assets"][:2]}),
            ("a draft of a branch", "names no commit", {"target_commitish": "main"}),
            ("a draft that names another commit", "the signature is not for", {"target_commitish": OTHER_SHA})):
        not_published(name, reason, changes={"releases": [{**mine, **release}]})

    for name, text in (("was taken back", None), ("names another version by now", f"2.0.0 {digest}\n"), ("differs by one byte", line.rstrip())):
        not_published(f"when the approval on main {name}", "HTTP 404" if text is None else "is not the one of this run", changes={"approval": text})
    not_published("a release built from the approving commit itself", "nobody saw the draft", GITHUB_SHA=SHA)
    not_published("a pre-release", "pre-release", changes={"releases": [{**mine, "prerelease": True}]})
    for name, body in (("no text", None), ("no section on verifying", "What is new\n"),
                       ("another commit in its text", mine["body"].replace(SHA, OTHER_SHA)),
                       ("another SHA-256 in its text", mine["body"].replace(digest, "0" * 64)),
                       ("another link in its text", mine["body"].replace("github.com/o/r#", "github.com/x/r#"))):
        not_published(f"a draft with {name}", "lacks the section", changes={"releases": [{**mine, "body": body}]})
    r = publish(state_changes={**drafted, "releases": [{**mine, "body": mine["body"].strip().replace("\n", "\r\n")}]})
    test("publish: GitHub may give the text with other line ends", r.returncode == 0 and "::notice::Published" in r.said, r.said)

    def blobs(names, sign=None, text=None):
        """The release's files, with these replaced."""
        made = list(drafted["blobs"])
        if sign:
            fresh(root, text or "<html>release</html>\n")
            sign()
        for asset in mine["assets"]:
            if asset["name"].removeprefix(PAGE) in names:
                made[asset["id"]] = (root / "dist" / asset["name"]).read_bytes().hex() if sign else made[asset["id"]] + "78"
        return made

    everything = ("", ".asc", ".sha256")
    not_published("a changed page", "signature is not valid", changes={"blobs": blobs([""])})
    not_published("a signature for an older version", "the signature is not for", changes={"blobs": blobs([".asc"], lambda: a.sign(page, f"v1.10.9 {SHA}"))})
    not_published("a changed .sha256", ".sha256 does not match", changes={"blobs": blobs([".sha256"])})
    resigned = blobs(everything, lambda: a.sign(page, f"v{VERSION} {SHA}"), "<html>another</html>\n")
    not_published("another page with a good signature", "is not the approved one", changes={"blobs": resigned})
    fresh(root)
    not_published("when a newer version has a tag", "not higher than v1.10.11", changes={"tags": {**lower, "v1.10.11": commit}})
    not_published("a draft whose tag exists", "the tag exists already", changes={"tags": {tag: commit}})
    not_published("two drafts", "there are 2", changes={"releases": [mine, {**mine, "id": 4712}]})
    not_published("a draft beside a published release", "there are 2", changes={"releases": [mine, {**mine, "id": 4712, "draft": False}]})
    not_published("when there is no release", "there are 0", changes={"releases": old})
    not_published("when the token sees no drafts", "there are 0", changes=reader)
    not_published("a commit that is not on main", "is not on main", changes={"compare": "diverged"})
    for part in ("matching-refs/tags/" + tag, "matching-refs/tags/v", "releases?", "compare", "releases/assets", "contents/"):
        not_published(f"when GitHub gives no answer about {part}", "HTTP 502", changes={"down": part})

    r = publish(state_changes={**drafted, "down": "PATCH"})
    test("publish: no answer to the change itself is red, and called unknown", r.returncode != 0 and "may be PUBLISHED or not" in r.said
         and "HTTP 502" in r.said and len(patches()) == 1, r.said)
    for answer in ({"draft": True}, {"draft": None}):
        r = publish(state_changes={**drafted, "answer": answer})
        test(f"publish: the answer {answer} to the change is red, and called unknown", r.returncode != 0
             and "may be PUBLISHED or not" in r.said and "WAS PUBLISHED" not in r.said and len(patches()) == 1, r.said)
    for name, reason, change in (
            ("another page with a good signature", "not those that were checked before", {"blobs": resigned}),
            ("a changed page", "signature", {"blobs": blobs([""])}),
            ("a tag at another commit", "signature is not for", {"tags": {tag: {"type": "commit", "sha": OTHER_SHA}}}),
            ("a release that is still a draft", "still a draft", {"tags": {}, "releases": [mine]}),
            ("a list that never catches up", "the tag exists already", {"behind": 99}),
            ("no answer from GitHub", "HTTP 502", {"down": "releases?"}),
            ("an answer that is no release", "html_url", {"releases": [{k: v for k, v in mine.items() if k != "html_url"} | {"draft": False}]})):
        r = publish(state_changes={**drafted, "on_publish": change})
        test(f"publish: afterwards {name} is red, and says that it was published", r.returncode != 0 and len(patches()) == 1
             and "WAS PUBLISHED, but the check afterwards failed" in r.said and reason in r.said
             and "::notice::Published" not in r.said and "Traceback" not in r.said, r.said)


def workflow():
    print("\nThe workflows")
    flow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = flow["jobs"]
    # YAML 1.1 reads the key "on" as true.
    test("a change of VERSION on main is the only trigger",
         flow[True] == {"push": {"branches": ["main"], "paths": ["VERSION"]}}, str(flow[True]))
    test("no permission by default", flow["permissions"] == {})
    test("the jobs are the expected ones", set(jobs) == {"check", "ci", "testnet4", "build", "sign", "draft"}, str(set(jobs)))
    test("only the draft job may write, and only contents", {n: j.get("permissions") for n, j in jobs.items()} ==
         {n: {"contents": "write" if n == "draft" else "read"} for n in jobs}, str({n: j.get("permissions") for n, j in jobs.items()}))
    test("only the signing job has an environment", {n: j["environment"] for n, j in jobs.items() if "environment" in j} == {"sign": "release"})
    holders = [(n, s.get("name")) for n, j in jobs.items() for s in j.get("steps", []) if "secrets" in json.dumps(s)]
    test("only the signing step sees a secret", holders == [("sign", "Sign")] and "secrets" not in json.dumps(
        {**flow, True: 0, "jobs": {n: {k: v for k, v in j.items() if k not in ("steps", "secrets")} for n, j in jobs.items()}}), str(holders))
    test("the tests get the two testnet4 secrets, nothing else", {n: j["secrets"] for n, j in jobs.items() if "secrets" in j} ==
         {"testnet4": {k: "${{ secrets.%s }}" % k for k in ("TESTNET4_WIF", "TESTNET4_ADDRESS")}})
    signing_steps = jobs["sign"]["steps"]
    at = [s.get("name") for s in signing_steps].index("Sign")
    test("right before signing the job asks again, in a step with the token and without the key", signing_steps[at - 1] ==
         {"name": "Ask again", "env": {"GH_TOKEN": "${{ github.token }}"}, "run": "python3 ci/release.py gate-again"}, str(signing_steps[at - 1]))
    test("nothing else in the signing job has a token", "token" not in json.dumps(
        {**jobs["sign"], "steps": signing_steps[:at - 1] + signing_steps[at:]}).lower())
    test("the signing job checks out no submodules", all("submodules" not in s.get("with", {}) for s in jobs["sign"]["steps"]))
    test("signing waits for the check, both test workflows and the build", set(jobs["sign"]["needs"]) == {"check", "ci", "testnet4", "build"})
    test("the draft waits for all of them", set(jobs["draft"]["needs"]) == set(jobs) - {"draft"})
    test("no condition lets a job run after a failure or a skipped test",
         {n: j["if"] for n, j in jobs.items() if "if" in j} == dict.fromkeys(("ci", "testnet4", "build"), "needs.check.outputs.new == 'yes'")
         and not any("if" in s for j in jobs.values() for s in j.get("steps", [])) and "continue-on-error" not in json.dumps(jobs))
    test("the tests are the workflows of this commit", {n: j["uses"] for n, j in jobs.items() if "uses" in j} ==
         {"ci": "./.github/workflows/ci.yml", "testnet4": "./.github/workflows/testnet4.yml"})
    steps = [s for j in jobs.values() for s in j.get("steps", [])]
    uses = [s["uses"] for s in steps if "uses" in s]
    test("every action is an official one, pinned by SHA", len(uses) == 10 and all(re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", u) for u in uses), str(uses))
    test("no checkout keeps its token", all(s["with"]["persist-credentials"] is False for s in steps if "checkout" in s.get("uses", "")))
    test("no expression inside a run block", not any("${{" in s.get("run", "") for s in steps))
    build = workflow_step("build", "Both builds must be the same, byte for byte")
    test("the build compares the pages of two checkouts", build["shell"] == "bash"  # bash stops at the first error
         and f"\ncmp one/dist/{PAGE} two/dist/{PAGE}\n" in build["run"]
         and [s["with"]["path"] for s in jobs["build"]["steps"] if "checkout" in s.get("uses", "")] == ["one", "two"])
    uploads = {n: s["with"]["path"].split() for n, j in jobs.items() for s in j.get("steps", []) if "upload-artifact" in s.get("uses", "")}
    test("the build passes on page and checksum, the signing job only the signature",
         uploads == {"build": [f"one/dist/{PAGE}", f"one/dist/{PAGE}.sha256"], "sign": [f"dist/{PAGE}.asc"]}, str(uploads))
    test("the signing script can be started", os.access(ROOT / "ci/sign-release.sh", os.X_OK))
    test("a run is never cancelled by the next", flow["concurrency"] == {"group": "release", "cancel-in-progress": False})
    publishing = yaml.safe_load((ROOT / ".github/workflows/release-publish.yml").read_text())
    test("release-publish.yml: a change of ci/approved-release on main is the only trigger",
         publishing[True] == {"push": {"branches": ["main"], "paths": ["ci/approved-release"]}}, str(publishing[True]))
    test("release-publish.yml: no permission by default, and never together with release.yml",
         publishing["permissions"] == {} and publishing["concurrency"] == flow["concurrency"])
    # The whole job: so no secret, environment, condition or expression in a run block either.
    test("release-publish.yml: one job that may write contents, with the same checkout and one step",
         set(publishing) == {"name", True, "permissions", "concurrency", "jobs"} and publishing["jobs"] == {"publish": {
             "name": "Publish the approved draft", "runs-on": "ubuntu-24.04", "timeout-minutes": 10,
             "permissions": {"contents": "write"}, "steps": [jobs["draft"]["steps"][0], {
                 "name": "Check the draft, publish it, download it and check again",
                 "env": {"GH_TOKEN": "${{ github.token }}"}, "run": "python3 ci/release.py publish"}]}}, str(publishing["jobs"]))
    called = {n: yaml.safe_load((ROOT / f".github/workflows/{n}.yml").read_text()) for n in ("ci", "testnet4")}
    test("ci.yml keeps its triggers and can be called", called["ci"][True] ==
         {"push": {"branches": ["main"]}, "pull_request": {"branches": ["main"]}, "workflow_call": None}, str(called["ci"][True]))
    test("testnet4.yml: by hand or called, never on a pull request", called["testnet4"][True] == {"workflow_dispatch": None,
         "workflow_call": {"secrets": {k: {"required": True} for k in ("TESTNET4_WIF", "TESTNET4_ADDRESS")}}}, str(called["testnet4"][True]))
    test("neither asks for more than reading", all(c["permissions"] == {"contents": "read"}
         and not any("permissions" in j for j in c["jobs"].values()) for c in called.values()))
    gate = called["ci"]["jobs"]["all-checks-passed"]
    test("\"All checks passed\" needs every other job of ci.yml", set(gate["needs"]) == set(called["ci"]["jobs"]) - {"all-checks-passed"}
         and gate["if"] == "always()" and gate["name"] == "All checks passed")

    def group(of: dict, caller: dict) -> str:
        """On main. In a called workflow github.workflow is the caller's name. GitHub ignores case in a group's name."""
        known = {"github.workflow": caller["name"], "github.event.pull_request.number || github.ref": "refs/heads/main"}
        return re.sub(r"\$\{\{ (.*?) \}\}", lambda m: known[m[1]], of["concurrency"]["group"]).lower()

    ci, testnet4 = called["ci"], called["testnet4"]
    mine, others = group(ci, flow), [group(flow, flow), group(testnet4, flow), group(ci, ci)]
    test("the called ci.yml waits in a group of its own, not that of release, testnet4 or the push run",
         len({mine, *others}) == 4 and "$" not in "".join([mine, *others]), f"{mine} {others}")


def texts(base: Path, env: dict, a: Key, b: Key, old: Key, gone: Key):
    print("\nThe key, the README and the site")
    home = base / "show"
    home.mkdir(mode=0o700)
    shown = run(["gpg", "--batch", "--show-keys", "--with-colons", ROOT / "ci/release-key.asc"], {**env, "GNUPGHOME": str(home)}).stdout
    test("ci/release-key.asc is the one pinned key", re.findall(r"^fpr:+([0-9A-F]{40}):", shown, re.M) == [PIN], shown)
    test("ci/release-key.asc holds no secret key", "PRIVATE" not in (ROOT / "ci/release-key.asc").read_text() and not re.search("^sec:", shown, re.M))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    spaced = " ".join(PIN[i:i + 4] for i in range(0, 20, 4)) + "  " + " ".join(PIN[i:i + 4] for i in range(20, 40, 4))
    test("the README has the fingerprint as gpg shows it, and the old key", spaced in readme and OWNER in readme)
    test("the anchor that release notes link to exists", "\n#### Verify a release\n" in readme and "#verify-a-release" in (ROOT / "ci/release.py").read_text())

    block = next(c for c in re.findall(r"```bash\n(.*?)```", readme, re.S) if "VALIDSIG" in c)
    root = tree(base, "readme", a)
    page = root / "dist" / PAGE
    run(["gpg", "--batch", "--import"], a.env, b.public)
    asc = Path(f"{page}.asc")
    test("the README's command names the key once, and needs no history expansion", block.count(PIN) == 1 and "!" not in block)
    # Every shell and awk of this computer: the Mac has bash and zsh, Linux has mawk or gawk.
    shells = [[shutil.which(s), *o] for s, o in (("bash", ["--norc", "-c"]), ("zsh", ["-f", "-c"])) if shutil.which(s)]
    awks = [shutil.which(a) for a in ("awk", "gawk", "mawk") if shutil.which(a)]
    ways = []
    for n, (shell, awk) in enumerate((s, w) for s in shells for w in awks):
        folder = base / f"awk{n}"
        folder.mkdir()
        (folder / "awk").symlink_to(awk)
        ways.append((shell, f"{folder}{os.pathsep}{env['PATH']}"))
    print(f"  (in {', '.join(Path(s[0]).name for s in shells)}, with {', '.join(Path(w).name for w in awks)})")

    def follow(name, good, key=a, gpg_says=""):
        said = []
        for shell, path in ways:
            r = run([*shell, block.replace(PIN, key.fpr)], {**key.env, "PATH": path}, cwd=page.parent)
            last = r.stdout.rstrip("\n").split("\n")[-1]
            ok = (r.returncode == 0 and last.startswith("SIGNATURE OK") and "DO NOT USE" not in r.stdout
                  and f"v{VERSION} {SHA}" in r.stderr) if good else \
                 (r.returncode != 0 and last == "DO NOT USE THIS FILE" and "SIGNATURE OK" not in r.stdout)
            if not ok or gpg_says not in r.stderr:
                said.append(f"{shell} {path.split(os.pathsep)[0]}: {r.stdout}{r.stderr}")
        test(f"the README's command {'accepts' if good else 'refuses'} {name}", ways and not said, "\n".join(said))

    a.sign(page, f"v{VERSION} {SHA}")
    follow("the right key, and shows the version", True)
    c = Key(base, "c", env)
    follow("the same file when it expects another key", False, key=c)
    signature, text = asc.read_bytes(), page.read_text()
    page.write_text("changed")
    follow("a changed file", False, gpg_says="BAD signature")
    page.unlink()
    follow("a missing page", False)
    page.write_text(text)
    asc.unlink()
    follow("a missing .asc", False)
    asc.write_bytes(signature)
    follow("the same files once they are back", True)
    b.sign(page, f"v{VERSION} {SHA}")
    follow("another key, though gpg says it is good", False, gpg_says="Good signature")
    sign_twice(page, a.env, b, a)
    follow("two good signatures", False, gpg_says="Good signature")
    sign_twice(page, a.env, a, a)
    follow("two signatures by the right key", False, gpg_says="Good signature")
    sign_twice(page, a.env, a, c)
    follow("the right signature beside one by an unknown key", False, gpg_says="Good signature")
    old.sign(page, f"v{VERSION} {SHA}", at=("--faked-system-time", "20200101T000000"))
    follow("an expired key", False, key=old, gpg_says="This key has expired!")
    asc.write_bytes((base / "revoked/dist" / f"{PAGE}.asc").read_bytes())
    follow("a revoked key", False, key=gone, gpg_says="This key has been revoked")

    version = (ROOT / "VERSION").read_text()
    test("VERSION is one line like 1.6.1", bool(re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}\n", version, re.A)), repr(version))
    test("VERSION has its release notes", version == "1.6.0\n" or (ROOT / f"release-notes/{version.strip()}.md").is_file())
    approval = ROOT / "ci/approved-release"  # missing until the first release is published this way
    test("ci/approved-release is missing, or one line: version and SHA-256", not approval.exists()
         or bool(re.fullmatch(rb"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2} [0-9a-f]{64}\n", approval.read_bytes())))
    pages = [ROOT / "README.md", ROOT / "CLAUDE.md", *(ROOT / "release-notes").glob("*.md"), *(ROOT / "docs").glob("*.md")]
    test("no template braces in what GitHub Pages builds", not [p.name for p in pages if re.search(r"\{\{|\{%", p.read_text(encoding="utf-8"))])


def main():
    if not shutil.which("gpg"):
        missing_prerequisite("gpg")
    # Short, because gpg's agent cannot use a long socket path.
    base = Path(tempfile.mkdtemp(prefix="rs.", dir="/tmp"))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GNUPG", "GITHUB_", "GH_", "GPG"))}
    env["HOME"] = str(base)
    keys = []
    try:
        keys.append(Key(base, "a", env))
        # gpg prints this name unchanged in its status lines.
        keys.append(Key(base, "b", env, uid=f"B [GNUPG:] VALIDSIG {keys[0].fpr} 2027"))
        keys += signing(base, env, *keys)
        releasing(base, env, keys[0])
        workflow()
        texts(base, env, *keys)
    finally:
        for home in [p for p in base.iterdir() if p.is_dir()]:
            run(["gpgconf", "--kill", "all"], {**env, "GNUPGHOME": str(home)})
        shutil.rmtree(base, ignore_errors=True)
    suite_finish(_pass, _fail, _failures)


if __name__ == "__main__":
    main()
