# Handoff, 2027-01-01: from the owner's Mac to Claude cloud sessions

Until now the work ran in one long session on the owner's Mac. From here on it runs in cloud sessions, which see only this
repository. `CLAUDE.md` has the architecture and the working rules; this file has the state, the owner's decisions and
what is not proven yet.

**Most important:** `main` is the live site, and people sign real money with it. Nothing is half done: no open pull request,
no open issue, v1.6.0 is released.

## State

| | |
|---|---|
| `main` | `6bc3343` (#40) before this file; CI green, and the live `qr_generator.js` was compared with it |
| Latest release | v1.6.0, 2026-12-31. #40 came after it and needs no release of its own |
| `testnet4.yml` on `main` | last run 2027-01-01 00:24 UTC, before #40: green |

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

Older versions: the offline files of v1.1.0 and v1.2.0 can lose money (dropped outputs); v1.3.0 pays less than the chosen
fee rate on legacy coins.

## What the owner decided

- **Chrome only.** Firefox and Tor testing was dropped ("Chrome is enough"). Do not propose it again.
- **Passport Prime, not SeedSigner or Coldcard's EDGE firmware**, signs Taproot in the tests.
- Refuse what is dangerous rather than warn about it, leave out features that are rarely needed, and automate what repeats.
- Every fix is tested with the suites it affects before it goes into a pull request.
- A merge is a deployment: ask before merging, unless the owner has already said yes to that change.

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
   Prime. The tests use simulators or the maker's signing code. Next step: one small testnet4 sweep with each.
2. **Two things not proven in the cloud** (see the first-session check below).

## Setup

`.claude/settings.json` starts `ci/cloud-session.sh`, which runs `ci/cloud-setup.sh --simulator`. From a clean state it took
3 min 25 s, and the 15 suites that need no key then passed in 935 s (2026-12-31). The download hosts that the environment must
allow are at the top of `ci/cloud-setup.sh`; the owner has added them to the default environment.

**First-session check:**

```bash
tail -3 /tmp/dustpan-setup.log          # did the setup start by itself and finish?
git submodule status                    # a leading "-" means: git submodule update --init
python3 tests/run_all.py --list         # only the three testnet4 suites may say SKIP
python3 tests/run_all.py > /tmp/run.log 2>&1; echo "exit $?"; tail -30 /tmp/run.log
```

Proven in a cloud session that was resumed on 2027-01-01: the start hook runs by itself, sets `COLDCARD_FIRMWARE` and finishes;
commits are signed with the session's own SSH key and GitHub shows them as verified (`%G?` prints `N` there, because the machine
has no list of trusted signers); `gh api` reads the checks. Not seen yet: (a) the setup in a brand-new session from today's
`main`, which also builds Prime's signer, (b) a pull request opened from the cloud. A cloud session asks the owner before it pushes.

**What differs from the Mac**

- The rule for keys needs the agents in `.claude/agents/`. `key-crypto-reviewer` runs on one fixed model; if that is not
  available, the merge waits.
- The `wt` command and the owner's personal skills are not there. Use a normal branch.
- The three testnet4 suites: `gh workflow run testnet4.yml --ref main`, or start it on the Actions page. Their key is in
  GitHub's `testnet4` environment and holds testnet coins only. Never print it.
- **Releases are signed on the owner's computer.** A cloud session prepares everything up to the signature and then asks.

## Elsewhere

The gift wallet is getting the same cloud setup, and after that a cleanup of its Python code, both in that repository.

## Left behind

Branches of merged pull requests are still on GitHub (`agent/…`). `git branch -r --no-merged origin/main` lists none, so all of
them are contained in `main`. Delete them only when the owner agrees.
