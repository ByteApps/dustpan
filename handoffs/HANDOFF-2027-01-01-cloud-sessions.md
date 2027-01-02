# Handoff, 2027-01-01: from the owner's Mac to Claude cloud sessions

Until now the work ran in one long session on the owner's Mac. From here on it runs in cloud sessions, which see only this
repository. `CLAUDE.md` has the architecture and the working rules; this file has the state, the owner's decisions and
what is not proven yet.

**Most important:** `main` is the live site, and people sign real money with it. No pull request and no issue is open
(apart from the one that updates this file), and v1.6.0 is released.

## State

| | |
|---|---|
| `main` | `7fdfc64` (#54) before this update; all checks were green in its release run. The live `index.html`, `app.js` and `donate.html` are the same as on `main` |
| Latest release | v1.7.0 is signed and drafted (2027-01-02), built from `7fdfc64` (#54); it was still a draft when this was written. The first real signing on GitHub worked, and the testnet4 wallet does reach the called `testnet4.yml`. Until it is published, v1.6.0 is the latest, without the fixes of #53 |
| `testnet4.yml` on `main` | last run by hand 2027-01-02 02:26 UTC, on `fb6bc7e`: green. Green again in the release run on `7fdfc64`, the same day |

## Shipped lately

| PR | What |
|---|---|
| #28 to #30 | Every suite runs without the owner's Mac |
| #31, #33 | A page served by `server.py --connect` really uses that node. Before v1.5.0 lookups and broadcasts on mainnet and testnet4 went to mempool.space |
| #32, #34 | "Remove the N smallest coins" with Undo; the page's own dialogs in place of `confirm()` |
| #36 | Passport Prime's signing code (`ngwallet`) in `cc-mixed` |
| #37, #39 | UR codes: scanning, and the "BBQr / UR" switch |
| #38 | Wrong tables in `qr_generator.js`: QR sizes 10 and 11 could not be read |
| #40 | One misplaced QR module; the generator never changes the text |
| #42 | Releases are built, tested, signed and drafted on GitHub after a merge that changes `VERSION` |
| #43 | The space around Undo is even in any font (CSS only). Tests wait for the network detection and for the preview; `security-clicks` runs alone |
| #45 | The dialog test no longer depends on a fast machine |
| #47, #48 | `CLAUDE.md` is short, the details are in `docs/`; the release test checks `docs/` for template braces |
| #49 | The check "Claude review": a fresh Claude reads every pull request. See "Review gate" in `docs/releases.md` |
| #50 | Plain names: "Create transaction to sign", "Send now", "Send everything" or "Send the rest". Larger targets on phones |

Older versions: the offline files of v1.1.0 and v1.2.0 can lose money (dropped outputs); v1.3.0 pays less than the chosen
fee rate on legacy coins.

## What the owner decided

- **Chrome only.** Firefox and Tor testing was dropped ("Chrome is enough"). Do not propose it again.
- **Passport Prime, not SeedSigner or Coldcard's EDGE firmware**, signs Taproot in the tests.
- Refuse what is dangerous rather than warn about it, leave out features that are rarely needed, and automate what repeats.
- Every fix is tested with the suites it affects before it goes into a pull request.
- **Sessions may push, open, review and merge pull requests** for work the owner asked for, after the review and green checks.
  Release code and everything under `.github/workflows/` need the owner's yes to that very change; so does publishing.
- **The page should be less intimidating.** Names came first (#50). Proposed, not approved: a summary before sending that also names the tip's
  recipient, a clear panel after sending, a better message about the fingerprint, and an "Advanced" section.
- **GitHub signs releases**, only on `main`, with a key of its own. Not on the owner's computer, and no key in a Claude environment.

## What was learned

- **A green count can hide an aborted run.** Read the exit code and look for `Traceback`. `run_all.py` does both.
- **A private key must never be put into capitals.** QR codes are smaller in capitals, and a WIF is case-sensitive. The gift
  wallet printed useless codes that way. `qr_generator.js` must stay identical to `js/qr_generator.js` in
  [the gift wallet](https://github.com/ByteApps/bitcoin-gift-paper-wallet).
- **Read a QR code back with another program** (jsQR), and at every size. Our own encoder and its tests shared the same wrong tables.
- **When a suite outgrows its time limit, split it.** That is why the security suite has parts.
- Bumping the `psbt-decoder` pin also needs `PINNED_DECODER` in `tests/test_pages_static.py`.
- `run_all.py --require` works only together with `--only`.
- An agent started with `isolation: "remote"` on the Mac ran on the Mac. It is no way to test the cloud.

## Open

1. **Real devices, blocked on the owner.** Never tried: a phone's camera, a Coldcard Q by QR code, SeedSigner, a real Passport
   Prime. On 2027-01-02 eleven regtest sweeps went by QR pictures only, read from the page's and the device's screen: the Q1
   simulator (1 and 7 coins), SeedSigner's own code (BIP84, BIP86, BIP49, as UR and as BBQr) and Passport Prime's signer (BIP84,
   BIP86, BIP49; its codes were drawn by SeedSigner's encoder). They found three faults, fixed in #53. What they cannot show: a
   lens, glare, focus, a small screen, the devices' menus, and Prime's own QR codes and export. Without the previous
   transaction, Prime's strict check refuses BIP84 coins. Next step: one small testnet4 sweep with each.
2. **A click on Combine that did nothing, once.** In one full cloud run on `051bcb5` the check "offline: a sweep signed by
   SeedSigner is scanned as UR and combined" (`unit`) failed: no error, no result. About 440 repetitions did not show it again,
   so the cause is unknown, and a fault of the page is not ruled out. Since #45 a failure prints where the click landed.
   Next step: when it fails again, read `clicks` in its output.
3. **The offline file cannot sweep a legacy coin (address starting with 1) with its WIF.** Create refuses and says to create the
   transaction with the online page, "then sign it here". But when every row has a key, `updateStepLayout()` hides the section where
   a PSBT is added, so there is no "here". README's Example 1 sends people there. Seen in a real browser on the built file. No money is at risk:
   nothing is created. Not fixed; the notes of v1.7.0 say so.
4. **Publishing by a merged `ci/approved-release` has never run on GitHub.** The tests use a fake `gh`. Watch the first run.
5. **Keys expire:** the release key on 2028-01-01, the owner's key of the releases up to v1.6.0 on 2027-09-29.

## Setup

`.claude/settings.json` starts `ci/cloud-session.sh`, which runs `ci/cloud-setup.sh --simulator`. From a clean state it took
3 min 25 s, and the 15 suites that need no key then passed in 935 s (2026-12-31). The download hosts that the environment must
allow are at the top of `ci/cloud-setup.sh`; the owner has added them to the default environment.

**First-session check:**

```bash
tail -3 /tmp/dustpan-setup.log          # did the setup start by itself and finish?
git submodule status                    # a leading "-" means: git submodule update --init
python3 tests/run_all.py --list         # only the three testnet4 suites may say SKIP
```

Proven in a brand-new cloud session on 2027-01-01: the setup runs by itself and builds everything, Prime's signer included; a commit
pushed from there is shown as verified on GitHub; a pull request can be opened and closed (#41). The first full run had
three failures, fixed in #43, and the one after #43 had two (see #45 and "Open"). With #45 a full run was green: 21 suites
passed in 19 min 21 s, the 3 testnet4 suites were skipped for want of a key. `git log`'s `%G?` prints `N` there,
because the machine has no list of trusted signers.

**What differs from the Mac**

- The rule for keys needs the agents in `.claude/agents/`. `key-crypto-reviewer` runs on one fixed model; if that is not
  available, the merge waits.
- The `wt` command and the owner's personal skills are not there. Use a normal branch.
- The three testnet4 suites: `gh workflow run testnet4.yml --ref main`, or start it on the Actions page. Their key is in
  GitHub's `testnet4` environment and holds testnet coins only. Never print it.
- **Releases**: see `docs/releases.md`. The same from everywhere, no key needed in the session.

## Elsewhere

The gift wallet has the same cloud setup, agents and rules. Its second version in Python was removed on 2027-01-01.

## Left behind

Branches of merged pull requests are still on GitHub (`agent/…`). `git branch -r --no-merged origin/main` lists none, so all of
them are contained in `main`. Delete them only when the owner agrees.
