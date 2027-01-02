#!/usr/bin/env python3
"""Browser security hardening tests (H2, H4, M7, L1, issues #1/#2).

These assert post-hardening behavior. Against unfixed main they must fail.
"""

# Fee rate 700 throughout: these forms leave a round 10,000-110,000 sats as the fee. At a low
# rate Create would rightly ask about the leftover, which is not what these tests are about
# (test_psbt_builder.py section 45d is).

from __future__ import annotations

import http.server
import json
import os
import re
import socket
import sys
import threading
import time
import traceback

from playwright.sync_api import Error as PlaywrightError, TimeoutError as PlaywrightTimeoutError, sync_playwright

from _dialogs import on_dialog
from _suite_exit import finish as suite_finish
from _txid import txid_of

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)

_pass = _fail = 0
_failures: list[str] = []

TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK"


def test(name, cond, detail=""):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f"  ✓ {name}")
    else:
        _fail += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))
        _failures.append(name)


def section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def start_http(port):
    handler = http.server.SimpleHTTPRequestHandler
    httpd = QuietHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


# In-page helpers for the signing-policy sections: throwaway keys, one-output
# previous transactions, and REAL signatures of any sighash type.
SIGNING_HELPERS_JS = r"""() => {
  const F = window._fn, B = window._Buffer, btc = window._bitcoin;
  const T = window.T = {};
  const hex = b => B.from(b).toString('hex');
  let n = 1;
  T.key = (type) => {
    const net = F.getSelectedNetwork();
    const kp = window._ECPair.makeRandom({ network: net, compressed: type !== 'p2pkh uncompressed' });
    const pubkey = B.from(kp.publicKey);
    const wpkh = pubkey.length === 33 ? btc.payments.p2wpkh({ pubkey, network: net }) : null;
    const pay = type === 'p2wpkh' ? wpkh
      : type === 'p2sh-p2wpkh' ? btc.payments.p2sh({ redeem: wpkh, network: net })
      : type.startsWith('p2pkh') ? btc.payments.p2pkh({ pubkey, network: net })
      : btc.payments.p2tr({ internalPubkey: F.toXOnly(pubkey), network: net });
    const prev = new btc.Transaction();
    prev.version = 2;
    prev.addInput(B.alloc(32, n++), 0);
    prev.addOutput(pay.output, 100000n);
    return { type, kp, pubkey, pay, address: pay.address, spk: hex(pay.output),
             redeem: type === 'p2sh-p2wpkh' ? B.from(wpkh.output) : null, prev, txid: prev.getId(), vout: 0 };
  };
  T.addRow = (k, wif) => F.addFetchedInput(k.txid, 0, 100000, k.spk, k.address, null, wif ? k.kp.toWIF() : null);
  // The same coin typed in by hand: only such a native SegWit or Taproot row has
  // its previous transaction looked up at Create.
  T.addManual = (k, wif) => {
    F.addInput(null, k.txid, 0, 100000, k.spk);
    if (!wif) return;
    const field = [...document.querySelectorAll('#utxoContainer .wif-key')].pop();
    field.value = k.kp.toWIF();
    field.dispatchEvent(new Event('input'));
  };
  // Sign input i of a Psbt with sighash t (0 = Taproot DEFAULT). The
  // sighashType field needed to produce it is dropped again unless keepField.
  T.sign = (psbt, i, k, t, keepField) => {
    const upd = {};
    const inp = psbt.data.inputs[i];
    if (t) upd.sighashType = t;
    if (k.type === 'p2tr' && !inp.tapInternalKey) upd.tapInternalKey = F.toXOnly(k.pubkey);
    if (k.type === 'p2sh-p2wpkh' && !inp.redeemScript) upd.redeemScript = k.redeem;
    if (Object.keys(upd).length) psbt.updateInput(i, upd);
    const signer = k.type === 'p2tr'
      ? k.kp.tweak(btc.crypto.taggedHash('TapTweak', F.toXOnly(k.pubkey))) : k.kp;
    psbt.signInput(i, signer, [t]);
    if (!keepField) delete inp.sighashType;
    return psbt;
  };
  // Standalone 1-in/1-out PSBT spending k.
  T.psbt = (k) => {
    const psbt = new btc.Psbt({ network: F.getSelectedNetwork() });
    const inp = { hash: k.txid, index: 0, sequence: 0xfffffffd };
    if (k.type === 'p2pkh') inp.nonWitnessUtxo = k.prev.toBuffer();
    else inp.witnessUtxo = { script: k.pay.output, value: 100000n };
    psbt.addInput(inp);
    psbt.addOutput({ address: T.key('p2wpkh').address, value: 90000n });
    return psbt;
  };
  T.finalHex = (psbt) => { psbt.finalizeAllInputs(); return psbt.extractTransaction().toHex(); };
  // Overwrites the sighash byte of an ECDSA partialSig (for types no library will sign).
  T.forgeByte = (psbt, i, byte) => {
    const sig = B.from(psbt.data.inputs[i].partialSig[0].signature);
    sig[sig.length - 1] = byte;
    psbt.data.inputs[i].partialSig[0].signature = sig;
    return psbt;
  };
  T.upload = (psbt) => F.addPsbtToList('signed.psbt', 'file', new Uint8Array(psbt.toBuffer()));
  T.created = () => btc.Psbt.fromHex(document.getElementById('psbtHex').textContent.trim(), { network: F.getSelectedNetwork() });
  // Fill the Create form: rows as [key, withWif], one fixed output, no tip.
  T.form = (rows, value, add = T.addRow) => {
    F.resetAll();
    document.getElementById('utxoContainer').innerHTML = '';
    document.getElementById('outputContainer').innerHTML = '';
    document.querySelector('.tip-preset[data-pct="0"]').click();
    rows.forEach(([k, wif]) => add(k, wif));
    T.dest = T.key('p2wpkh').address;
    F.addOutput(null, T.dest, value || 90000);
    document.getElementById('feeRate').value = '700';
    F.updateOutputPercentages();
  };
  // Count WIF signing without changing it.
  T.signCalls = 0;
  const proto = btc.Psbt.prototype, realSign = proto.signInput;
  T.realSign = realSign;
  T.countSigning = () => { T.signCalls = 0; proto.signInput = function (...a) { T.signCalls++; return realSign.apply(this, a); }; };
  T.stopCounting = () => { proto.signInput = realSign; };
}"""


def signing_sections(browser, base):
    """Output metadata, sighash policy, HD origin registry, form edits (A-D)."""
    state = {"tip": 900000, "accept": True, "posts": [], "utxos": {}, "hold": False, "held": [],
             "hold_tx": False, "held_tx": [], "hold_tip": False, "held_tip": [],
             "hold_post": False, "held_post": [], "txs": {}, "tx_asked": []}
    dialogs: list[tuple[str, str]] = []
    page = browser.new_context().new_page()
    page.add_init_script("window.__TEST_MODE__ = true;")

    def record(d):
        dialogs.append((d.type, d.message))
        d.accept() if state["accept"] else d.dismiss()

    on_dialog(page, record)

    def route(rt, req):
        """Hermetic: only the local static server is real."""
        url = req.url
        if req.method == "POST" and url.endswith("/tx"):
            state["posts"].append(req.post_data)
            if state["hold_post"]:
                state["held_post"].append(rt)
                return None
            return rt.fulfill(status=200, content_type="text/plain", body=txid_of(req.post_data))
        if url.endswith("/blocks/tip/height"):
            if state["hold_tip"]:
                state["held_tip"].append(rt)
                return None
            return rt.fulfill(status=200, content_type="text/plain", body=str(state["tip"]))
        if "/tx/" in url and url.endswith("/hex"):
            txid = url.split("/tx/")[1].split("/")[0]
            state["tx_asked"].append(txid)
            if txid in state["txs"]:
                return rt.fulfill(status=200, content_type="text/plain", body=state["txs"][txid],
                                  headers={"Access-Control-Allow-Origin": "*"})
        if state["hold_tx"] and "/tx/" in url and url.endswith("/hex"):
            state["held_tx"].append(rt)
            return None
        if "/address/" in url and url.endswith("/utxo"):
            addr = url.split("/address/")[1].split("/")[0]
            if state["hold"]:  # answered later, by release()
                state["held"].append((addr, rt))
                return None
            return rt.fulfill(status=200, content_type="application/json",
                              body=json.dumps(state["utxos"].get(addr, [])))
        if url.startswith(base.rsplit("/", 1)[0]) or url.startswith(("data:", "blob:")):
            return rt.continue_()
        return rt.abort()

    page.route("**/*", route)
    page.goto(base)
    page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
    page.select_option("#network", "testnet")
    page.wait_for_function("() => window._fn.tipHeight === 900000", timeout=10000)
    page.evaluate(SIGNING_HELPERS_JS)
    page.evaluate("() => { window._fn.txRetryUnit = 1; }")  # failed lookups are repeated without a pause

    def text():
        return "\n".join(m for _, m in dialogs)

    def confirms():
        return [m for t, m in dialogs if t == "confirm"]

    def click(sel):
        """Real button click; waits until its async handler has settled."""
        dialogs.clear()
        page.click(sel)
        page.wait_for_timeout(400)

    def create():
        click("#createPsbt")
        # Until the click has been dealt with; a busy computer needs longer.
        page.wait_for_function("() => !document.getElementById('createPsbt').disabled", timeout=20000)

    def to_broadcast():
        page.click("#nextToSign")

    def final_hex():
        return page.evaluate("() => window._fn.finalTxHex")

    # ----------------------------------------------------------
    section("Signing A. Output key-origin metadata is complete or absent")
    # ----------------------------------------------------------
    a = page.evaluate(
        """() => {
          const F = window._fn, B = window._Buffer, hex = b => b ? B.from(b).toString('hex') : null;
          const origin = { xfp: 'aabbccdd', derivationPath: "m/49'/1'/0'/1/3" };
          const run = (k, extra) => {
            const psbt = F.createPsbtFromInputs(
              [{ txid: '11'.repeat(32), vout: 0, value: 100000, scriptPubKey: T.key('p2wpkh').spk }],
              [{ address: k.address, value: 90000, ...origin, pubkey: hex(k.pubkey), ...extra }], 0, '');
            const o = window._bitcoin.Psbt.fromHex(psbt.toHex()).data.outputs[0];  // as a device reads it
            const d = (o.bip32Derivation || [])[0], t = (o.tapBip32Derivation || [])[0];
            return {
              fields: Object.keys(o).filter(f => f !== 'unknownKeyVals').sort(),
              redeemMatches: o.redeemScript
                ? hex(window._bitcoin.crypto.hash160(o.redeemScript)) === k.spk.slice(4, 44) : null,
              xfp: hex((d || t || {}).masterFingerprint), path: (d || t || {}).path,
              pubOk: d ? hex(d.pubkey) === hex(k.pubkey) : null,
            };
          };
          const other = hex(T.key('p2wpkh').pubkey);
          // A P2SH output that is not P2SH-P2WPKH, with a claimed origin.
          const msig = T.key('p2wpkh');
          msig.pay = window._bitcoin.payments.p2sh({ hash: B.alloc(20, 7), network: F.getSelectedNetwork() });
          msig.address = msig.pay.address; msig.spk = hex(msig.pay.output);
          const res = { };
          for (const type of ['p2sh-p2wpkh', 'p2wpkh', 'p2tr']) {
            const k = T.key(type);
            res[type] = run(k, {});
            res[type + ' wrong pubkey'] = run(k, { pubkey: other });
            res[type + ' bad fingerprint'] = run(k, { xfp: 'aabbccdz' });
            res[type + ' no fingerprint'] = run(k, { xfp: '' });
            res[type + ' relative path'] = run(k, { derivationPath: '0/5' });
          }
          res['foreign p2sh'] = run(msig, {});
          return res;
        }"""
    )
    n = a["p2sh-p2wpkh"]
    test("P2SH-P2WPKH output: bip32Derivation comes with a redeemScript",
         n["fields"] == ["bip32Derivation", "redeemScript"], f"{n}")
    test("P2SH-P2WPKH output: hash160(redeemScript) matches the scriptPubKey", n["redeemMatches"] is True, f"{n}")
    test("P2SH-P2WPKH output: fingerprint, path and pubkey are the given ones",
         n["xfp"] == "aabbccdd" and n["path"] == "m/49'/1'/0'/1/3" and n["pubOk"] is True, f"{n}")
    test("P2WPKH output: bip32Derivation only", a["p2wpkh"]["fields"] == ["bip32Derivation"]
         and a["p2wpkh"]["xfp"] == "aabbccdd" and a["p2wpkh"]["pubOk"] is True, f"{a['p2wpkh']}")
    test("P2TR output: tapInternalKey + tapBip32Derivation only",
         a["p2tr"]["fields"] == ["tapBip32Derivation", "tapInternalKey"] and a["p2tr"]["xfp"] == "aabbccdd",
         f"{a['p2tr']}")
    for name, r in a.items():
        if name not in ("p2sh-p2wpkh", "p2wpkh", "p2tr"):
            test(f"{name}: output is completely bare", r["fields"] == [], f"{r}")
    # A failure inside the redeemScript step must not leave the derivation behind.
    r = page.evaluate(
        """() => {
          const k = T.key('p2sh-p2wpkh'), F = window._fn;
          const o = { address: k.address, value: 1, xfp: 'aabbccdd', derivationPath: "m/49'/1'/0'/1/3",
                      pubkey: window._Buffer.from(k.pubkey).toString('hex') };
          const net = F.getSelectedNetwork();
          const good = F.outputOriginFields(o, net);
          return { good: Object.keys(good || {}).sort(), badPath: F.outputOriginFields({ ...o, derivationPath: 'm/x' }, net) };
        }"""
    )
    test("outputOriginFields: all fields or null",
         r["good"] == ["bip32Derivation", "redeemScript"] and r["badPath"] is None, f"{r}")

    # ----------------------------------------------------------
    section("Signing B1. Sighash checkers: every type, place and script")
    # ----------------------------------------------------------
    FLAGS = {0x01: "SIGHASH_ALL (", 0x02: "SIGHASH_NONE (", 0x03: "SIGHASH_SINGLE (",
             0x81: "SIGHASH_ALL|ANYONECANPAY", 0x82: "SIGHASH_NONE|ANYONECANPAY",
             0x83: "SIGHASH_SINGLE|ANYONECANPAY", 0x00: "SIGHASH_DEFAULT"}
    m = page.evaluate(
        """() => {
          const F = window._fn, B = window._Buffer, hex = b => B.from(b).toString('hex'), out = [];
          for (const type of ['p2wpkh', 'p2sh-p2wpkh', 'p2pkh', 'p2tr']) {
            for (const t of [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x00]) {
              const k = T.key(type);
              // No library signs or finalizes ECDSA with 0x00: forge that byte.
              const forge = t === 0 && type !== 'p2tr';
              const make = () => T.sign(T.psbt(k), 0, k, forge ? 1 : t);
              const finalize = (p) => {
                const sig = forge ? hex(p.data.inputs[0].partialSig[0].signature) : null;
                p.finalizeAllInputs();
                const i0 = p.data.inputs[0];
                for (const f of forge ? ['finalScriptSig', 'finalScriptWitness'] : []) {
                  if (i0[f]) i0[f] = B.from(hex(i0[f]).replace(sig, sig.slice(0, -2) + '00'), 'hex');
                }
                return p;
              };
              document.getElementById('utxoContainer').innerHTML = '';
              const partial = F.checkPsbtSighashes(forge ? T.forgeByte(make(), 0, 0) : make());
              const fin = finalize(make());
              const final = F.checkPsbtSighashes(fin);
              const raw = fin.extractTransaction().toHex();
              const rawUnknown = F.checkFinalTxSighashes(raw);
              T.addRow(k, false);
              const rawKnown = F.checkFinalTxSighashes(raw);
              out.push({ type, t, outpoint: k.txid + ':0', partial, final, rawUnknown, rawKnown });
            }
          }
          document.getElementById('utxoContainer').innerHTML = '';
          return out;
        }"""
    )
    test("matrix covers 4 script types x 7 sighash bytes", len(m) == 28)
    for r in m:
        allowed = r["t"] == 0x01 or (r["t"] == 0 and r["type"] == "p2tr")
        places = ("partial", "final", "rawUnknown", "rawKnown")
        if allowed:
            ok = all(r[p] is None for p in places)
        else:
            ok = all(r[p] and f"Input #1 ({r['outpoint']})" in r[p] and FLAGS[r["t"]] in r[p]
                     and "does not lock in the whole transaction" in r[p]
                     and "Sign again with the default sighash (ALL)" in r[p] for p in places)
        test(f"{r['type']} 0x{r['t']:02x}: {'accepted' if allowed else 'rejected and named'} in PSBT, final PSBT, raw tx",
             ok, f"{r}")

    r = page.evaluate(
        """() => {
          const F = window._fn, B = window._Buffer, btc = window._bitcoin, c = F.checkPsbtSighashes;
          const w = T.key('p2wpkh'), t = T.key('p2tr'), res = {};
          // Set directly (updateInput refuses 0) and re-parse, as an upload would be.
          const field = (k, v) => { const p = T.psbt(k); p.data.inputs[0].sighashType = v;
                                    return c(btc.Psbt.fromHex(p.toHex(), { network: F.getSelectedNetwork() })); };
          res.unsigned = c(T.psbt(w));
          res.f = [1, 0, 2, 0x81].map(v => field(w, v));
          res.ft = [1, 0, 2, 0x81].map(v => field(t, v));
          // Schnorr signature + explicit 0x00 byte
          const p = T.sign(T.psbt(t), 0, t, 0);
          p.data.inputs[0].tapKeySig = B.concat([B.from(p.data.inputs[0].tapKeySig), B.from([0])]);
          res.schnorr65zero = c(p);
          // Script path: a real leaf <xonly> CHECKSIG and its control block
          const xonly = B.from(F.toXOnly(t.pubkey));
          const leaf = B.concat([B.from([0x20]), xonly, B.from([0xac])]);
          const schnorr = B.from(t.kp.signSchnorr(B.alloc(32, 9)));
          const sig = byte => byte ? B.concat([schnorr, B.from([byte])]) : schnorr;
          const control = B.concat([B.from([0xc0]), xonly]);
          const q = T.psbt(t);
          const tss = byte => { q.data.inputs[0].tapScriptSig = [{ pubkey: xonly, leafHash: B.alloc(32, 1), signature: sig(byte) }]; return c(q); };
          res.tapScriptSig = [tss(0), tss(1), tss(0x81), tss(0x02)];
          const raw = (witness, script) => {
            const tx = new btc.Transaction(); tx.version = 2;
            tx.addInput(B.alloc(32, 5), 0, 0xfffffffd, script);
            tx.addOutput(w.pay.output, 1000n);
            if (witness) tx.setWitness(0, witness);
            return F.checkFinalTxSighashes(tx.toHex());
          };
          const annex = B.from([0x50, 1, 2]);
          res.keypathAnnex = [raw([sig(0), annex]), raw([sig(1), annex]), raw([sig(0x83), annex])];
          res.scriptPath = [raw([sig(0), leaf, control]), raw([sig(1), leaf, control]), raw([sig(0x81), leaf, control])];
          // Leaf script that is itself 65 bytes, and 65-byte DATA in a hash-lock leaf: not signatures
          const hashLeaf = B.concat([B.from([0xa8, 0x20]), B.alloc(32, 3), B.from([0x88, 0x20]), xonly, B.from([0xac])]);
          res.legitScriptPath = [raw([sig(0), B.alloc(65, 2), control]), raw([sig(0), sig(0x81), hashLeaf, control]),
                                 raw([sig(0), leaf, B.concat([control, B.alloc(32, 0x81)])])];
          // P2WSH 1-of-2 multisig, real ECDSA signatures
          const der = byte => { const s = T.sign(T.psbt(w), 0, w, 1); return B.from(T.forgeByte(s, 0, byte).data.inputs[0].partialSig[0].signature); };
          const ms = B.concat([B.from([0x51, 0x21]), w.pubkey, B.from([0x21]), t.pubkey, B.from([0x52, 0xae])]);
          const e = B.alloc(0);
          res.p2wsh = [raw([e, der(1), ms]), raw([e, der(0x81), ms])];
          const push = b => B.concat([B.from(b.length > 75 ? [0x4c, b.length] : [b.length]), b]);
          res.p2sh = [raw(null, B.concat([B.from([0]), push(der(1)), push(ms)])), raw(null, B.concat([B.from([0]), push(der(3)), push(ms)]))];
          // P2WSH hash lock: preimage and script are data
          res.p2wshData = raw([B.alloc(32, 0x81), B.concat([B.from([0xa8, 0x20]), B.alloc(32, 3), B.from([0x87])])]);
          res.empty = raw(null, undefined);
          res.undecodable = F.checkFinalTxSighashes('deadbeef');
          // A false prevout claim (says P2WSH, really key-path Taproot) must not skip the check
          const lie = T.sign(T.psbt(t), 0, t, 0x81); lie.finalizeAllInputs();
          lie.data.inputs[0].witnessUtxo = { script: B.concat([B.from([0, 0x20]), B.alloc(32, 4)]), value: 100000n };
          res.lie = c(lie);
          const junk = T.sign(T.psbt(w), 0, w, 1); junk.data.inputs[0].partialSig[0].signature = B.alloc(71, 1);
          res.junk = c(junk);
          return res;
        }"""
    )
    test("unsigned PSBT: nothing to reject", r["unsigned"] is None, f"{r['unsigned']}")
    test("declared sighashType on ECDSA input: only ALL allowed",
         r["f"][0] is None and all(r["f"][1:]) and "SIGHASH_NONE" in r["f"][2] and "ANYONECANPAY" in r["f"][3], f"{r['f']}")
    test("declared sighashType on Taproot input: DEFAULT and ALL allowed",
         r["ft"][0] is None and r["ft"][1] is None and all(r["ft"][2:]), f"{r['ft']}")
    test("65-byte Schnorr signature ending 0x00 rejected", bool(r["schnorr65zero"]), f"{r['schnorr65zero']}")
    test("tapScriptSig: DEFAULT/ALL accepted, 0x81/0x02 rejected",
         r["tapScriptSig"][:2] == [None, None] and all(r["tapScriptSig"][2:]), f"{r['tapScriptSig']}")
    test("taproot key path with annex: signature still judged",
         r["keypathAnnex"][:2] == [None, None] and bool(r["keypathAnnex"][2]), f"{r['keypathAnnex']}")
    test("taproot script path, signature-only leaf: DEFAULT/ALL accepted, 0x81 rejected",
         r["scriptPath"][:2] == [None, None] and bool(r["scriptPath"][2]), f"{r['scriptPath']}")
    test("taproot script path: leaf script, control block and hash-lock data are not signatures",
         r["legitScriptPath"] == [None, None, None], f"{r['legitScriptPath']}")
    test("P2WSH multisig: ALL accepted, 0x81 rejected", r["p2wsh"][0] is None and bool(r["p2wsh"][1]), f"{r['p2wsh']}")
    test("legacy P2SH multisig: ALL accepted, SINGLE rejected", r["p2sh"][0] is None and bool(r["p2sh"][1]), f"{r['p2sh']}")
    test("P2WSH hash lock data accepted", r["p2wshData"] is None, f"{r['p2wshData']}")
    test("input without any signature: not a sighash problem", r["empty"] is None, f"{r['empty']}")
    test("undecodable hex left to the decode step", r["undecodable"] is None, f"{r['undecodable']}")
    test("false prevout claim is rejected, not skipped", bool(r["lie"]), f"{r['lie']}")
    test("unreadable ECDSA signature rejected", "cannot be read" in (r["junk"] or ""), f"{r['junk']}")

    # ----------------------------------------------------------
    section("Signing B2. Sighash policy through the real buttons")
    # ----------------------------------------------------------
    def create_unsigned(kind, rows_js="[[k, false]]"):
        page.evaluate("([kind]) => { const k = window.K = T.key(kind); const k2 = window.K2 = T.key(kind);"
                      # fee of 10,000 sats, small enough that Create does not ask about it
                      f" const rows = {rows_js}; T.form(rows, rows.length * 100000 - 10000); }}", [kind])
        create()
        built = page.evaluate("() => ({ vis: document.getElementById('psbtResult').style.display,"
                              " n: T.created().data.inputs.length, intent: !!window._fn.intentSnapshot,"
                              " signed: T.created().data.inputs.some(window._fn.isInputSigned) })")
        return built["vis"] != "none" and built["intent"] and not built["signed"] and not text()

    for flag, name in ((0x81, "SIGHASH_ALL|ANYONECANPAY"), (0x02, "SIGHASH_NONE")):
        test(f"0x{flag:02x}: unsigned PSBT created through the form", create_unsigned("p2wpkh"), text())
        page.evaluate("(t) => T.upload(T.sign(T.created(), 0, K, t))", flag)
        to_broadcast()
        click("#combinePsbt")
        outpoint = page.evaluate("() => K.txid + ':0'")
        test(f"Combine rejects externally signed 0x{flag:02x}",
             name in text() and outpoint in text() and "Input #1 (" in text() and final_hex() is None, text())

    # Good signatures go all the way: ECDSA ALL and Taproot DEFAULT.
    for kind, flag in (("p2wpkh", 0x01), ("p2tr", 0x00)):
        test(f"{kind}: unsigned PSBT created through the form", create_unsigned(kind), text())
        page.evaluate("(t) => T.upload(T.sign(T.created(), 0, K, t))", flag)
        to_broadcast()
        click("#combinePsbt")
        good = final_hex()
        test(f"Combine finalizes a good {kind} signature without any dialog", bool(good) and not dialogs, text())
        state["posts"].clear()
        click("#broadcastTx")
        test(f"Broadcast sends the good {kind} transaction once", state["posts"] == [good] and not dialogs,
             f"{len(state['posts'])} posts, {text()}")

    # Device-finalized input
    create_unsigned("p2wpkh")
    fin = page.evaluate(
        """() => { const p = T.sign(T.created(), 0, K, 0x81); p.finalizeAllInputs(); T.upload(p);
                   const i = p.data.inputs[0]; return !!i.finalScriptWitness && !i.partialSig; }""")
    test("setup: uploaded input is device-finalized, no partialSig left", fin is True)
    to_broadcast()
    click("#combinePsbt")
    test("Combine rejects a device-finalized 0x81 input by name",
         "SIGHASH_ALL|ANYONECANPAY" in text() and final_hex() is None, text())

    # A bad signature hidden behind a good one for the same key
    create_unsigned("p2wpkh")
    page.evaluate("() => { T.upload(T.sign(T.created(), 0, K, 1)); T.upload(T.sign(T.created(), 0, K, 0x81)); }")
    to_broadcast()
    click("#combinePsbt")
    test("each upload is checked before combine keeps only one signature",
         "SIGHASH_ALL|ANYONECANPAY" in text() and final_hex() is None, text())

    # Mixed sweep: no WIF is used on a rejected PSBT
    for flag, good in ((0x81, False), (0x01, True)):
        ok = create_unsigned("p2wpkh", "[[k, true], [k2, false]]")
        test(f"mixed sweep 0x{flag:02x}: created with the WIF input unsigned", ok, text())
        page.evaluate("(t) => { T.upload(T.sign(T.created(), 1, K2, t)); T.countSigning(); }", flag)
        to_broadcast()
        click("#combinePsbt")
        calls = page.evaluate("() => { T.stopCounting(); return T.signCalls; }")
        if good:
            test("mixed sweep: good device signature, WIF signs once, finalized", calls == 1 and bool(final_hex()),
                 f"calls={calls} {text()}")
        else:
            test("mixed sweep: rejected before any WIF signing",
                 calls == 0 and "Input #2 (" in text() and "ANYONECANPAY" in text() and final_hex() is None,
                 f"calls={calls} {text()}")

    # Raw transaction by QR, with and without a session intent
    create_unsigned("p2wpkh")
    bad_raw = page.evaluate("() => T.finalHex(T.sign(T.created(), 0, K, 0x81))")
    good_raw = page.evaluate("() => T.finalHex(T.sign(T.created(), 0, K, 1))")
    to_broadcast()
    dialogs.clear()
    page.evaluate("(h) => window._fn.handleScannedQR(h)", bad_raw)
    test("scanned raw tx with 0x81 rejected (matching intent)",
         "SIGHASH_ALL|ANYONECANPAY" in text() and final_hex() is None
         and "rejected" in page.text_content("#qrScanProgress"), text())
    page.evaluate("(h) => { window._fn.finalPsbt = null; window._fn.finalTxHex = h;"
                  " document.getElementById('broadcastSection').style.display = ''; }", bad_raw)
    state["posts"].clear()
    click("#broadcastTx")
    test("Broadcast refuses a held 0x81 transaction and sends nothing",
         "Not sending" in text() and "ANYONECANPAY" in text() and state["posts"] == [], text())
    page.evaluate("() => window._fn.resetAll()")
    dialogs.clear()
    page.evaluate("(h) => window._fn.handleScannedQR(h)", bad_raw)
    test("scanned foreign raw tx with 0x81: hard reject, no confirm offered",
         "ANYONECANPAY" in text() and confirms() == [] and final_hex() is None, f"{dialogs}")
    dialogs.clear()
    page.evaluate("(h) => window._fn.handleScannedQR(h)", good_raw)
    test("scanned foreign raw tx with ALL: still accepted after the usual confirm",
         len(confirms()) == 1 and final_hex() == good_raw, f"{dialogs}")

    # Inline all-WIF path: self-check on its own output
    page.evaluate(
        """() => {
          T.form([[T.key('p2wpkh'), true]]);
          window._bitcoin.Psbt.prototype.signInput = function (i, kp) {
            this.updateInput(i, { sighashType: 0x81 });
            T.realSign.call(this, i, kp, [0x81]);
            delete this.data.inputs[i].sighashType;
            return this;
          };
        }""")
    create()
    page.evaluate("() => T.stopCounting()")
    test("inline all-WIF path rejects its own output if it is not ALL",
         "ANYONECANPAY" in text() and final_hex() is None, text())
    create()
    test("inline all-WIF path: normal signing passes the self-check", bool(final_hex()) and not dialogs, text())

    # ----------------------------------------------------------
    section("Signing C. HD origin registry covers every imported xpub")
    # ----------------------------------------------------------
    w = page.evaluate(
        """() => {
          window._fn.resetAll();
          const v = window.__vendor, B = window._Buffer, net = window._bitcoin.networks.testnet;
          const bip32 = v.BIP32Factory(v.ecc);
          return [1, 2].map(seed => {
            const root = bip32.fromSeed(B.alloc(32, seed), net);
            const acct = root.derivePath("m/84'/1'/0'");
            const addr = (c, i) => window._bitcoin.payments.p2wpkh({
              pubkey: B.from(acct.derive(c).derive(i).publicKey), network: net }).address;
            return { xfp: B.from(root.fingerprint).toString('hex'), tpub: acct.neutered().toBase58(),
                     recv: addr(0, 0), change: addr(1, 7),
                     changePub: B.from(acct.derive(1).derive(7).publicKey).toString('hex') };
          });
        }""")
    test("setup: two wallets with different fingerprints", w[0]["xfp"] != w[1]["xfp"])

    def import_wallet(wallet, txid):
        state["utxos"] = {wallet["recv"]: [{"txid": txid, "vout": 0, "value": 100000, "status": {"confirmed": True}}]}
        page.fill("#fetchAddress", wallet["tpub"])
        page.click("#fetchUtxosBtn")
        page.wait_for_selector("#hdImportStepType", state="visible", timeout=8000)
        page.click(".hd-type-card >> nth=0")
        page.click("#hdAddrList input >> nth=0")
        page.click("#hdImportGo")
        page.wait_for_selector("#hdImportOverlay", state="hidden", timeout=15000)

    import_wallet(w[0], "a1" * 32)
    import_wallet(w[1], "b2" * 32)
    test("setup: both wallets imported through the dialog",
         page.locator("#utxoContainer [data-utxo]").count() == 2 and page.locator(".xpub-xfp").count() == 2)
    page.click('.tip-preset[data-pct="0"]')
    page.evaluate("() => { document.getElementById('outputContainer').innerHTML = ''; }")
    page.evaluate("([a, b]) => { window._fn.addOutput(null, a, 90000); window._fn.addOutput(null, b, 90000); }",
                  [w[0]["change"], w[1]["change"]])
    page.fill("#feeRate", "700")

    def origins():
        return page.evaluate(
            "() => window._fn.gatherOutputs().map(o => o.xfp === undefined ? null : [o.xfp, o.derivationPath, o.pubkey])")

    want = [[x["xfp"], "m/84'/1'/0'/1/7", x["changePub"]] for x in w]
    test("no fingerprint typed: no origin on either change address", origins() == [None, None], f"{origins()}")
    xfp0, xfp1 = page.locator(".xpub-xfp").nth(0), page.locator(".xpub-xfp").nth(1)
    xfp0.fill(w[0]["xfp"][:7])
    test("incomplete fingerprint: still no origin", origins() == [None, None], f"{origins()}")
    xfp0.fill(w[0]["xfp"])
    test("FIRST xpub's un-imported change address gets its own fingerprint and path",
         origins() == [want[0], None], f"{origins()}")
    xfp1.fill(w[1]["xfp"])
    test("both change addresses resolve, each to its own wallet", origins() == want, f"{origins()}")
    create()
    got = page.evaluate(
        """() => { const h = b => window._Buffer.from(b).toString('hex'), p = T.created();
          const f = l => l.map(o => (o.bip32Derivation || []).map(d => [h(d.masterFingerprint), d.path]));
          return { ins: f(p.data.inputs), outs: f(p.data.outputs) }; }""")
    test("created PSBT carries the right origin on every input and output",
         got == {"ins": [[[x["xfp"], "m/84'/1'/0'/0/0"]] for x in w],
                 "outs": [[[x["xfp"], "m/84'/1'/0'/1/7"]] for x in w]}, f"{got} {text()}")
    xfp0.fill("deadbeef")
    test("changing the fingerprint updates the origin", origins()[0] == ["deadbeef"] + want[0][1:], f"{origins()}")
    xfp0.fill("")
    test("clearing the fingerprint removes the origin", origins() == [None, want[1]], f"{origins()}")
    # The imported (listed) address itself, after the same clear: no stale copy
    test("cleared fingerprint: no stale origin for the wallet's own input address",
         page.evaluate("(a) => window._fn.knownOriginFor(a)", w[0]["recv"]) is None)
    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = false; }")
    xfp0.fill("zzzzzzzz")
    create()
    test("malformed input fingerprint blocks Create", "valid fingerprint" in text(), text())
    xfp0.fill(w[0]["xfp"])
    page.evaluate("() => window._fn.resetAll()")
    test("resetAll clears registry, wallets and fingerprints",
         page.evaluate("(l) => window._fn.knownOriginsByAddress.size === 0 && l.every(a => window._fn.knownOriginFor(a) === null)",
                       [w[0]["change"], w[1]["change"], w[0]["recv"]]) is True)

    # ----------------------------------------------------------
    section("Signing D. Editing the form after Create is noticed")
    # ----------------------------------------------------------
    CHANGED = "The form changed after you created this transaction"
    out_value = page.locator("#outputContainer .output-value").first

    def signed_and_ready():
        ok = create_unsigned("p2wpkh")
        page.evaluate("() => T.upload(T.sign(T.created(), 0, K, 1))")
        return ok and page.evaluate("() => !!window._fn.createdForm")

    edits = {
        "amount": lambda: out_value.fill("70000"),
        "destination": lambda: page.locator("#outputContainer .output-address").first.fill(
            page.evaluate("() => window.EDITED = T.key('p2wpkh').address")),
        "tip": lambda: page.fill("#tipSats", "500"),
        "added input": lambda: page.evaluate("() => T.addRow(T.key('p2wpkh'), false)"),
        "removed input": lambda: page.click("#utxoContainer .remove"),
        "lock time off": lambda: page.click('.locktime-preset[data-mode="none"]'),
        "lock time height": lambda: page.fill("#locktimeBlock", "850000"),
    }
    for name, edit in edits.items():
        ready = signed_and_ready()
        edit()
        dest = page.evaluate("() => T.dest")
        page.click('#stepIndicator .step[data-step="2"]')  # the real way there after an edit
        state["accept"] = False
        click("#combinePsbt")
        state["accept"] = True
        test(f"edited {name}: Combine asks, showing what is really sent; Cancel stops",
             ready and len(confirms()) == 1 and CHANGED in text() and f"send 1 output, 90,000 sats:\n#1: 90,000 sats (0.0009 BTC)\n{dest}" in text()
             and final_hex() is None, f"ready={ready} {dialogs}")
    test("the confirm never shows the edited destination or amount",
         "70000" not in text() and str(page.evaluate("() => window.EDITED")) not in text())

    # Fee edit with a wipe output: the wiped amount changes
    page.evaluate("() => { const k = window.K = T.key('p2wpkh'); T.form([[k, false]]); }")
    page.check("#outputContainer .output-wipe")
    create()
    before = page.evaluate("() => { T.upload(T.sign(T.created(), 0, K, 1)); return Number(T.created().txOutputs[0].value); }")
    page.fill("#feeRate", "20")
    page.click('#stepIndicator .step[data-step="2"]')  # the real way there after an edit
    click("#combinePsbt")
    test("edited fee rate (wipe output): Combine asks and lists the created amount",
         len(confirms()) == 1 and f"#1: {before:,} sats (" in text(), f"{before} {dialogs}")
    test("accepting the confirm finalizes the created transaction", bool(final_hex()), text())
    state["posts"].clear()
    state["accept"] = False
    click("#broadcastTx")
    state["accept"] = True
    test("Broadcast asks again; Cancel sends nothing",
         len(confirms()) == 1 and CHANGED in text() and state["posts"] == [], f"{dialogs}")
    click("#broadcastTx")
    test("Broadcast after accepting sends the created transaction",
         state["posts"] == [final_hex()] and len(confirms()) == 1, f"{dialogs}")
    test("successful broadcast clears the captured form", page.evaluate("() => window._fn.createdForm") is None)

    # No WIF is used when the user cancels
    create_unsigned("p2wpkh", "[[k, true], [k2, false]]")
    page.evaluate("() => { T.upload(T.sign(T.created(), 1, K2, 1)); T.countSigning(); }")
    out_value.fill("70000")
    page.click('#stepIndicator .step[data-step="2"]')  # the real way there after an edit
    state["accept"] = False
    click("#combinePsbt")
    state["accept"] = True
    calls = page.evaluate("() => { T.stopCounting(); return T.signCalls; }")
    test("Cancel at Combine: no WIF signing happened", len(confirms()) == 1 and calls == 0, f"calls={calls} {dialogs}")

    # Not edits: WIF typed and cleared, new tip height
    ready = signed_and_ready()
    page.evaluate("() => { const t = document.querySelector('#utxoContainer .wif-toggle'); t.click(); }")
    page.fill("#utxoContainer .wif-key", page.evaluate("() => K.kp.toWIF()"))
    test("setup: WIF accepted on the row", page.evaluate("() => window._fn.allUtxosHaveWif()") is True)
    test("entering a WIF is not a form change", page.evaluate("() => window._fn.formChangedSinceCreate()") is False)
    page.click("#utxoContainer .wif-toggle")  # accepting the key folded the field away
    page.click("#utxoContainer .wif-clear")
    test("clearing a WIF is not a form change",
         page.evaluate("() => !window._fn.allUtxosHaveWif() && !window._fn.formChangedSinceCreate()") is True)
    state["tip"] = 900005
    page.click("#refreshLocktime")
    page.wait_for_function("() => document.getElementById('locktimeBlock').value === '900005'", timeout=8000)
    page.click('#stepIndicator .step[data-step="2"]')  # the real way there after an edit
    click("#combinePsbt")
    state["posts"].clear()
    created_lt = page.evaluate("() => window._fn.intentSnapshot.locktime")
    test("new tip height in auto mode: Combine does not ask",
         ready and not dialogs and bool(final_hex()) and created_lt == 900000, f"lt={created_lt} {dialogs}")
    click("#broadcastTx")
    test("unchanged form: Broadcast does not ask", not dialogs and len(state["posts"]) == 1, f"{dialogs}")

    # A second Create replaces the capture; editing back restores it
    create_unsigned("p2wpkh")
    out_value.fill("70000")
    changed = page.evaluate("() => window._fn.formChangedSinceCreate()")
    out_value.fill("90000")
    back = page.evaluate("() => window._fn.formChangedSinceCreate()")
    out_value.fill("70000")
    create()
    page.evaluate("() => T.upload(T.sign(T.created(), 0, K, 1))")
    to_broadcast()
    click("#combinePsbt")
    test("edit detected, editing back is no change", changed is True and back is False)
    test("re-Create replaces the captured form: no question", not dialogs and bool(final_hex()), f"{dialogs}")
    # Removing an input leaves tip and wipe up to date, so Create + WIF stays quiet
    page.evaluate("() => { T.form([[T.key('p2wpkh'), false], [T.key('p2wpkh'), false]]);"
                  " document.querySelector('.tip-preset[data-pct=\"0.99\"]').click(); }")
    page.check("#outputContainer .output-wipe")
    page.click("#utxoContainer .remove >> nth=0")
    test("removing an input recalculates the preset tip", page.input_value("#tipSats") == "990",
         page.input_value("#tipSats"))
    # resetAll / clearIntent
    page.evaluate("() => window._fn.resetAll()")
    create_unsigned("p2wpkh")
    had = page.evaluate("() => !!window._fn.createdForm")
    page.evaluate("() => window._fn.clearIntent()")
    test("clearIntent clears the captured form", had and page.evaluate("() => window._fn.createdForm") is None)
    create_unsigned("p2wpkh")
    page.evaluate("() => window._fn.resetAll()")
    test("resetAll clears the captured form", page.evaluate("() => window._fn.createdForm") is None)

    # ----------------------------------------------------------
    section("Signing E. Key-origin paths follow the extended key")
    # ----------------------------------------------------------
    def hd_wallet(base_path, kind):
        """Throwaway wallet from a fixed seed; keys derived from the root, not through the xpub."""
        return page.evaluate(
            """([base, kind]) => {
              const v = window.__vendor, B = window._Buffer, btc = window._bitcoin, net = btc.networks.testnet;
              const root = v.BIP32Factory(v.ecc).fromSeed(B.alloc(32, 9), net);
              const node = base === 'm' ? root : root.derivePath(base);
              const at = (tail) => {
                const pubkey = B.from(root.derivePath(base + '/' + tail).publicKey);
                const wpkh = btc.payments.p2wpkh({ pubkey, network: net });
                const pay = kind === 'p2sh-p2wpkh' ? btc.payments.p2sh({ redeem: wpkh, network: net })
                  : kind === 'p2tr' ? btc.payments.p2tr({ internalPubkey: window._fn.toXOnly(pubkey), network: net }) : wpkh;
                return { address: pay.address,
                         pub: (kind === 'p2tr' ? B.from(window._fn.toXOnly(pubkey)) : pubkey).toString('hex') };
              };
              let key = node.neutered().toBase58();
              if (kind === 'p2sh-p2wpkh') {  // same key as an upub, which selects BIP49
                const raw = B.from(v.bs58check.decode(key));
                B.from('044a5262', 'hex').copy(raw, 0);
                key = v.bs58check.encode(raw);
              }
              const parsed = v.BIP32Factory(v.ecc).fromBase58(window._fn.normalizeExtendedKey(key).key, net);
              return { key, depth: parsed.depth, index: parsed.index, xfp: B.from(root.fingerprint).toString('hex'),
                       recv: at('0/0'), change: at('1/7') };
            }""", [base_path, kind])

    def import_and_fill(wal, kind, txid):
        """Import 0/0 through the dialog, send to change 1/7, type the fingerprint; override off."""
        page.evaluate("() => window._fn.resetAll()")
        state["utxos"] = {wal["recv"]["address"]: [
            {"txid": txid, "vout": 0, "value": 100000, "status": {"confirmed": True}}]}
        page.fill("#fetchAddress", wal["key"])
        page.click("#fetchUtxosBtn")
        if kind != "p2sh-p2wpkh":
            page.wait_for_selector("#hdImportStepType", state="visible", timeout=8000)
            page.click(f".hd-type-card >> nth={1 if kind == 'p2tr' else 0}")
        page.click("#hdAddrList input >> nth=0")
        page.click("#hdImportGo")
        page.wait_for_selector("#hdImportOverlay", state="hidden", timeout=15000)
        page.click('.tip-preset[data-pct="0"]')
        page.evaluate("(a) => { document.getElementById('outputContainer').innerHTML = '';"
                      " window._fn.addOutput(null, a, 90000); }", wal["change"]["address"])
        page.fill("#feeRate", "700")
        page.fill(".xpub-xfp", wal["xfp"])
        page.uncheck("#softwareSignerOverride")
        return page.locator("#utxoContainer [data-utxo]").count() == 1

    def built():
        """[fingerprint, path, pubkey] of the created PSBT's input and output; None when nothing was created."""
        return page.evaluate(
            """() => {
              if (document.getElementById('psbtResult').style.display === 'none') return null;
              const h = b => window._Buffer.from(b).toString('hex'), p = T.created();
              const f = o => [...(o.bip32Derivation || []), ...(o.tapBip32Derivation || [])]
                .map(d => [h(d.masterFingerprint), d.path, h(d.pubkey)]);
              return { ins: p.data.inputs.map(f), outs: p.data.outputs.map(f) };
            }""")

    H = 0x80000000
    known = [  # name, base path, script type, depth, child number, input path, change path
        ("BIP84 account 0", "m/84'/1'/0'", "p2wpkh", 3, H, "m/84'/1'/0'/0/0", "m/84'/1'/0'/1/7"),
        ("BIP84 account 1", "m/84'/1'/1'", "p2wpkh", 3, H + 1, "m/84'/1'/1'/0/0", "m/84'/1'/1'/1/7"),
        ("BIP49 account 0", "m/49'/1'/0'", "p2sh-p2wpkh", 3, H, "m/49'/1'/0'/0/0", "m/49'/1'/0'/1/7"),
        ("BIP49 account 1", "m/49'/1'/1'", "p2sh-p2wpkh", 3, H + 1, "m/49'/1'/1'/0/0", "m/49'/1'/1'/1/7"),
        ("BIP86 account 1", "m/86'/1'/1'", "p2tr", 3, H + 1, "m/86'/1'/1'/0/0", "m/86'/1'/1'/1/7"),
        ("master key (depth 0)", "m", "p2wpkh", 0, 0, "m/0/0", "m/1/7"),
    ]
    for i, (name, base_path, kind, depth, child, in_path, out_path) in enumerate(known):
        wal = hd_wallet(base_path, kind)
        ready = import_and_fill(wal, kind, f"{0xc0 + i:02x}" * 32)
        test(f"setup {name}: imported, depth {depth}, child number {child}",
             ready and wal["depth"] == depth and wal["index"] == child, f"{wal}")
        create()
        got = built()
        test(f"{name}: input path {in_path}, change path {out_path}",
             got == {"ins": [[[wal["xfp"], in_path, wal["recv"]["pub"]]]],
                     "outs": [[[wal["xfp"], out_path, wal["change"]["pub"]]]]} and not dialogs, f"{got} {text()}")

    unknown = [  # name, base path, depth, child number
        ("depth 1", "m/84'", 1, H + 84),
        ("depth 4", "m/48'/1'/0'/2'", 4, H + 2),
        ("depth 3, unhardened", "m/84'/1'/5", 3, 5),
    ]
    row_path = page.locator("#utxoContainer .hw-path")
    for i, (name, base_path, depth, child) in enumerate(unknown):
        wal = hd_wallet(base_path, "p2wpkh")
        ready = import_and_fill(wal, "p2wpkh", f"{0xd0 + i:02x}" * 32)
        test(f"setup {name}: imported, depth {depth}, child number {child}, override off",
             ready and wal["depth"] == depth and wal["index"] == child
             and not page.is_checked("#softwareSignerOverride"), f"{wal}")
        create()
        test(f"{name}: Create is blocked and asks for the full path",
             built() is None and "Cannot create the PSBT" in text() and "Full path needed" in text()
             and 'missing: full path starting with m/, now "0/0")' in text()
             and "by its zpub/xpub instead" not in text(), f"{built()} {text()}")
        page.check("#softwareSignerOverride")
        create()
        test(f"{name}: with the override the PSBT is created without any key origin",
             built() == {"ins": [[]], "outs": [[]]} and not dialogs, f"{built()} {text()}")
        page.uncheck("#softwareSignerOverride")
        page.click("#utxoContainer .hw-toggle")
        row_path.fill(f"{base_path}/0/1")
        create()
        test(f"{name}: a full path to another address is refused",
             page.input_value("#utxoContainer .hw-pubkey") == "" and "missing: public key" in text(), text())
        row_path.fill(f"{base_path}/0/0")
        create()
        got = built()
        test(f"{name}: typing the full path on the row makes it work, override off",
             got == {"ins": [[[wal["xfp"], f"{base_path}/0/0", wal["recv"]["pub"]]]], "outs": [[]]}
             and not dialogs, f"{got} {text()}")

    # Whatever reaches the PSBT builder (manual and WIF rows included)
    r = page.evaluate(
        """() => {
          const run = (type, path, withWif) => {
            const k = T.key(type);
            const p = window._fn.createPsbtFromInputs(
              [{ txid: k.txid, vout: 0, value: 100000, scriptPubKey: k.spk, xfp: 'aabbccdd', derivationPath: path,
                 pubkey: window._Buffer.from(k.pubkey).toString('hex'), wif: withWif ? k.kp.toWIF() : '' }],
              [{ address: k.address, value: 90000 }], 0, '');
            const o = window._bitcoin.Psbt.fromHex(p.toHex()).data.inputs[0];
            return [...(o.bip32Derivation || []), ...(o.tapBip32Derivation || [])].map(d => d.path);
          };
          const out = { good: [], bad: [] };
          for (const type of ['p2wpkh', 'p2sh-p2wpkh', 'p2tr']) for (const wif of [false, true]) {
            out.good.push(run(type, "m/84'/1'/0'/0/5", wif));
            for (const path of ['0/5', "84'/1'/0'/0/5", '/0/5', 'm', 'm/']) out.bad.push([type, wif, path, run(type, path, wif)]);
          }
          return out;
        }""")
    test("setup: a full path is written on every input type", r["good"] == [["m/84'/1'/0'/0/5"]] * 6, f"{r['good']}")
    test("a path not starting with m/ is never written on an input",
         len(r["bad"]) == 30 and all(b[3] == [] for b in r["bad"]), f"{[b for b in r['bad'] if b[3]]}")

    # ----------------------------------------------------------
    section("Signing F. Download and final-tx QR ask after a form edit")
    # ----------------------------------------------------------
    downloads = []
    page.on("download", lambda d: downloads.append(d))

    def finalized(edit):
        """Create, sign, optionally edit the amount, Combine (accepting). The QR button is offline-only: unhide it."""
        ok = signed_and_ready()
        if edit:
            out_value.fill("70000")
        page.click('#stepIndicator .step[data-step="2"]')
        click("#combinePsbt")
        page.evaluate("() => { document.getElementById('showFinalTxQr').style.display = ''; }")
        downloads.clear()
        return (ok and bool(final_hex()) and page.is_visible("#showFinalTxQr") and not page.is_visible("#finalTxQrDisplay")
                and page.evaluate("() => window._fn.formChangedSinceCreate()") is edit)

    def downloaded():
        return [open(d.path(), encoding="utf-8").read() for d in downloads]

    test("setup: finalized, form unchanged", finalized(False), text())
    click("#downloadFinalPsbt")
    test("unchanged form: Download does not ask", not dialogs and downloaded() == [final_hex()], f"{dialogs}")
    click("#showFinalTxQr")
    test("unchanged form: QR does not ask", not dialogs and page.is_visible("#finalTxQrDisplay"), f"{dialogs}")

    page.click("#showFinalTxQr")
    test("setup: finalized, form changed", finalized(True), text())
    sends = f"#1: 90,000 sats (0.0009 BTC)\n{page.evaluate('() => T.dest')}"
    state["accept"] = False
    click("#downloadFinalPsbt")
    test("changed form: Download asks, showing what is really sent; Cancel downloads nothing",
         len(confirms()) == 1 and CHANGED in text() and sends in text() and "70000" not in text()
         and downloads == [], f"{dialogs} {downloads}")
    click("#showFinalTxQr")
    test("changed form: QR asks, showing what is really sent; Cancel shows nothing",
         len(confirms()) == 1 and CHANGED in text() and sends in text() and "70000" not in text()
         and not page.is_visible("#finalTxQrDisplay"), f"{dialogs}")
    state["accept"] = True
    click("#downloadFinalPsbt")
    test("changed form, accepted: Download saves the created transaction",
         len(confirms()) == 1 and downloaded() == [final_hex()], f"{dialogs}")
    click("#showFinalTxQr")
    test("changed form, accepted: QR is shown", len(confirms()) == 1 and page.is_visible("#finalTxQrDisplay"), f"{dialogs}")
    state["accept"] = False
    click("#showFinalTxQr")
    state["accept"] = True
    test("hiding an open QR does not ask", not dialogs and not page.is_visible("#finalTxQrDisplay"), f"{dialogs}")

    # ----------------------------------------------------------
    section("Signing G. A reset or network switch cancels running lookups")
    # ----------------------------------------------------------
    STEP1, STEP2 = ('#stepIndicator .step[data-step="%d"]' % i for i in (1, 2))

    def status():
        return page.text_content("#fetchStatus")

    def rows():
        return page.locator("#utxoContainer [data-utxo]").count()

    def wifs():
        """Keys still held by rows on the page or by the rows a test put in window.OLD."""
        return page.evaluate("() => [...document.querySelectorAll('#utxoContainer [data-utxo]'), ...(window.OLD || [])]"
                             ".filter(x => window._fn.getRowWif(x)).length")

    def held(count):
        for _ in range(100):
            if len(state["held"]) >= count:
                break
            page.wait_for_timeout(50)
        return len(state["held"]) == count

    def release(index=0, txid=None):
        addr, rt = state["held"].pop(index)
        rt.fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"},
                   body=json.dumps([{"txid": txid or os.urandom(32).hex(), "vout": 0, "value": 100000}]))
        page.wait_for_timeout(300)

    def start_lookup(what):
        """A fresh page with one real lookup of `what` waiting for the backend's answer."""
        page.select_option("#network", "testnet")
        page.evaluate("() => { window._fn.resetAll(); window.OLD = []; }")
        state["held"].clear()
        state["hold"] = True
        k = page.evaluate("() => { const k = window.K = T.key('p2wpkh'); return { wif: k.kp.toWIF(), address: k.address }; }")
        page.fill("#fetchAddress", w[0]["tpub"] if what == "xpub" else k[what])
        page.click("#fetchUtxosBtn")
        if what == "xpub":
            page.click(".hd-type-card >> nth=0")
            page.click("#hdAddrList input >> nth=0")
            page.click("#hdImportGo")
        return held(1) and rows() == 0

    def reset():
        if page.is_visible("#hdImportOverlay"):
            page.evaluate("() => window._fn.resetAll()")  # the dialog covers the step circles
        else:
            click(STEP1)

    def switch():
        page.evaluate("() => { const n = document.getElementById('network'); n.value = 'mainnet';"
                      " n.dispatchEvent(new Event('change')); }") if page.is_visible("#hdImportOverlay") \
            else page.select_option("#network", "mainnet")

    for what in ("wif", "address", "xpub"):
        for name, leave in (("reset", reset), ("network switch", switch)):
            ready = start_lookup(what)
            test(f"setup {what}, {name}: lookup running, nothing added yet", ready, f"{len(state['held'])} {rows()}")
            leave()
            release()
            extra = len(state["held"])
            test(f"{what} lookup, then {name}: no row, no WIF, reported as cancelled",
                 rows() == 0 and wifs() == 0 and page.locator(".utxo-source-label").count() == 0
                 and "cancelled" in status() and "Nothing was added." in status() and extra == 0
                 and not page.is_visible("#hdImportOverlay"),
                 f"rows={rows()} wifs={wifs()} more={extra} {status()}")
            state["hold"] = False

    ready = start_lookup("wif")
    release()
    ready = ready and held(1)  # the second (Taproot) lookup
    reset()
    release()
    test("reset during the second WIF lookup: nothing added",
         ready and rows() == 0 and wifs() == 0 and "cancelled" in status(), status())

    # Away and back: the network value is the same again, the page is not
    ready = start_lookup("wif")
    page.select_option("#network", "mainnet")
    page.select_option("#network", "testnet")
    release()
    test("network switched away and back: nothing added", ready and rows() == 0 and "cancelled" in status(), status())

    # A cancelled lookup leaves the newer one alone
    ready = start_lookup("address")
    reset()
    newer = page.evaluate("() => T.key('p2wpkh').address")
    page.fill("#fetchAddress", newer)
    page.click("#fetchUtxosBtn")
    ready = ready and held(2)
    release()
    test("cancelled lookup does not overwrite the newer lookup's status",
         ready and rows() == 0 and status().startswith("Looking for coins"), status())
    release()
    test("the newer lookup still adds its row", rows() == 1 and status().startswith("Added 1 coin"), status())

    # Two lookups without a reset both work
    ready = start_lookup("address")
    page.fill("#fetchAddress", page.evaluate("() => T.key('p2wpkh').kp.toWIF()"))
    page.click("#fetchUtxosBtn")
    ready = ready and held(2)
    release(1)
    release()
    ready = ready and held(1)
    release()
    test("two lookups at once, no reset: all three rows added, two with a WIF",
         ready and rows() == 3 and wifs() == 2 and "Added" in status(), f"{rows()} {wifs()} {status()}")
    page.select_option("#network", "regtest")
    state["hold"] = True
    page.fill("#fetchAddress", page.evaluate("() => T.key('p2wpkh').address"))
    page.click("#fetchUtxosBtn")
    ready = held(1)
    release()
    state["hold"] = False
    test("regtest lookup is not mistaken for a network switch", ready and rows() == 1, f"{rows()} {status()}")
    page.select_option("#network", "testnet")

    page.evaluate("() => { T.form([[T.key('p2wpkh'), true]]);"
                  " window.OLD = [...document.querySelectorAll('#utxoContainer [data-utxo]')]; }")
    before = wifs()
    reset()
    test("reset drops the WIF of the removed rows themselves", before == 2 and wifs() == 0, f"{before} {wifs()}")

    # ----------------------------------------------------------
    section("Signing H. Path range, public key and fingerprint belong to the input")
    # ----------------------------------------------------------
    def manual_row(kind, path="m/84'/1'/0'/0/5", key="own", override=False):
        """One manual row with a complete key origin; key: own, other or xonly. Then the real Create."""
        page.evaluate(
            """([kind, path, key]) => {
              const F = window._fn, k = T.key(kind), o = T.key(kind);
              T.form([]);
              F.addInput(null, k.txid, 0, 100000, k.spk);
              if (kind === 'p2pkh') F.rawTxCache.set(k.txid, k.prev.toHex());  // Create refuses it otherwise
              const row = document.querySelector('#utxoContainer [data-utxo]');
              const hex = b => window._Buffer.from(b).toString('hex');
              window.PUB = key === 'other' ? hex(o.pubkey) : key === 'xonly' ? hex(F.toXOnly(k.pubkey)) : hex(k.pubkey);
              row.querySelector('.hw-xfp').value = 'aabbccdd';
              row.querySelector('.hw-path').value = path;
              row.querySelector('.hw-pubkey').value = window.PUB;
              F.updateOutputPercentages();
            }""", [kind, path, key])
        page.set_checked("#softwareSignerOverride", override)
        create()
        return built()

    for num in ("2147483648", "2147483648'", "4294967296", "99999999999"):
        for override in (False, True):
            got = manual_row("p2wpkh", f"m/84'/1'/0'/0/{num}", override=override)
            test(f"path number {num}, override {override}: Create blocked with a clear message",
                 got is None and "below 2147483648" in text() and f"/0/{num}" in text() and len(dialogs) == 1, f"{got} {text()}")
    got = manual_row("p2wpkh", "m/84'/1'/2147483647'/0/2147483647")
    test("path number 2147483647 is still accepted and written unchanged",
         got is not None and got["ins"][0][0][1] == "m/84'/1'/2147483647'/0/2147483647" and not dialogs, f"{got} {text()}")
    test("isFullKeyPath: out-of-range numbers refused in every position",
         page.evaluate("""() => ["m/2147483648/0", "m/84'/4294967296'/0", "m/0/2147483648"].some(window._fn.isFullKeyPath)""") is False)

    for kind, keys in (("p2wpkh", ["own"]), ("p2sh-p2wpkh", ["own"]), ("p2pkh", ["own"]), ("p2tr", ["own", "xonly"])):
        for key in keys:
            got = manual_row(kind, key=key)
            pub = page.evaluate("() => PUB")
            want_pub = pub[-64:] if kind == "p2tr" else pub
            test(f"{kind}: matching public key ({key}) is written",
                 got is not None and got["ins"] == [[["aabbccdd", "m/84'/1'/0'/0/5", want_pub]]] and not dialogs, f"{got} {text()}")
        for override in (False, True):
            got = manual_row(kind, key="other", override=override)
            test(f"{kind}: another key is refused at Create, override {override}",
                 got is None and "public key does not match this input's script" in text() and ":0" in text()
                 and ("only P2SH-P2WPKH" in text() and "clear the key" in text()) is (kind == "p2sh-p2wpkh"), f"{got} {text()}")
    page.set_checked("#softwareSignerOverride", True)

    page.evaluate("() => window._fn.resetAll()")
    import_wallet(w[0], "e1" * 32)
    page.click("#addInputButton")
    page.evaluate("() => window._fn.addInput()")
    page.evaluate("(x) => { document.querySelectorAll('#utxoContainer .hw-xpub')[2].value = x; }", w[1]["tpub"])
    ready = rows() == 3
    page.fill(".xpub-xfp", w[0]["xfp"])
    got = page.evaluate("() => [...document.querySelectorAll('#utxoContainer [data-utxo] .hw-xfp')].map(e => e.value)")
    test("a label's fingerprint reaches its own rows, not manual rows below it",
         ready and got == [w[0]["xfp"], "", ""], f"{got}")

    # ----------------------------------------------------------
    section("Signing I. False prevout claims, and Combine without a Create")
    # ----------------------------------------------------------
    r = page.evaluate(
        """() => {
          const F = window._fn, B = window._Buffer, btc = window._bitcoin, cat = (...a) => B.concat(a.map(x => B.from(x)));
          F.resetAll();
          const sha = b => btc.crypto.sha256(b), h160 = b => btc.crypto.hash160(b);
          const wsh = s => cat([0, 0x20], sha(s)), sh = s => cat([0xa9, 0x14], h160(s), [0x87]);
          const push = b => b.length ? cat(b.length > 75 ? [0x4c, b.length] : [b.length], b) : B.from([0]);
          const k = T.key('p2wpkh'), a = T.key('p2wpkh').pubkey, c = T.key('p2wpkh').pubkey, t = T.key('p2tr');
          const der = byte => B.from(T.forgeByte(T.sign(T.psbt(k), 0, k, 1), 0, byte).data.inputs[0].partialSig[0].signature);
          const schnorr = byte => { const s = B.from(t.kp.signSchnorr(B.alloc(32, 9))); return byte ? cat(s, [byte]) : s; };
          const xonly = B.from(F.toXOnly(t.pubkey)), leaf = cat([0x20], xonly, [0xac]), control = cat([0xc0], xonly);
          const annex = cat([0x50], B.alloc(10, 1)), e = B.alloc(0);
          const ms = cat([0x52, 0x21], k.pubkey, [0x21], a, [0x21], c, [0x53, 0xae]);
          const csv = cat([0x02, 0x90, 0x00, 0xb2, 0x75, 0x21], k.pubkey, [0xac]);
          const cltv = cat([0x03, 0, 0, 1, 0xb1, 0x75, 0x21], k.pubkey, [0xac]);
          const pre = B.alloc(32, 6);
          const htlc = cat([0x82, 0x01, 0x20, 0x88, 0xa8, 0x20], sha(pre), [0x88, 0x21], k.pubkey, [0xac]);
          // 33 bytes starting 0x03: the same size and first byte as a public key
          const keySized = cat([0x03, 0, 0, 1, 0xb1, 0x75, 0x82, 0x01, 0x20, 0x88, 0xa9, 0x14], h160(pre), [0x87]);
          const make = (spk, scriptSig, wit) => {
            const p = new btc.Psbt({ network: F.getSelectedNetwork() });
            p.addInput({ hash: 'cd'.repeat(32), index: 0, sequence: 0xfffffffd, witnessUtxo: { script: spk, value: 100000n } });
            p.addOutput({ address: k.address, value: 90000n });
            if (scriptSig) p.updateInput(0, { finalScriptSig: scriptSig });
            if (wit) p.updateInput(0, { finalScriptWitness: cat([wit.length], ...wit.map(i => cat([i.length], i))) });
            return p;
          };
          const judge = p => [F.checkPsbtSighashes(p), F.checkFinalTxSighashes(p.extractTransaction(true).toHex(), p)];
          const good = {
            'P2WSH 2-of-3': make(wsh(ms), null, [e, der(1), der(1), ms]),
            'P2WSH relative timelock': make(wsh(csv), null, [der(1), csv]),
            'P2WSH absolute timelock': make(wsh(cltv), null, [der(1), cltv]),
            'P2WSH hash lock': make(wsh(htlc), null, [der(1), pre, htlc]),
            'P2WSH key-sized hash lock script': make(wsh(keySized), null, [pre, keySized]),
            'P2SH 2-of-3': make(sh(ms), cat([0], push(der(1)), push(der(1)), push(ms))),
            'P2SH timelock': make(sh(cltv), cat(push(der(1)), push(cltv))),
            'P2SH hash lock': make(sh(htlc), cat(push(der(1)), push(pre), push(htlc))),
            'P2SH-P2WSH 2-of-3': make(sh(wsh(ms)), push(wsh(ms)), [e, der(1), der(1), ms]),
          };
          const p2pkSig = der(0x81);  // each der() call signs another transaction
          const lies = {
            'key path + annex as P2WSH': make(wsh(annex), null, [schnorr(0x81), annex]),
            'lone key-path signature as P2WSH': make(wsh(schnorr(0x81)), null, [schnorr(0x81)]),
            'script path as P2WSH': make(wsh(control), null, [schnorr(0x81), leaf, control]),
            'script path + annex as P2WSH': make(wsh(annex), null, [schnorr(0x81), leaf, control, annex]),
            'P2PK signature as P2SH': make(sh(p2pkSig), push(p2pkSig)),
          };
          window.LIES = lies;
          const map = o => Object.fromEntries(Object.entries(o).map(([n, p]) => [n, judge(p)]));
          return { keySized: keySized.length, good: map(good), lies: map(lies),
                   honest: judge(make(wsh(annex), null, [schnorr(1), annex])) };
        }""")
    test("setup: key-sized script is 33 bytes", r["keySized"] == 33)
    for name, got in r["good"].items():
        test(f"{name}: accepted when only the PSBT says so", got == [None, None], f"{got}")
    test("claimed P2WSH hiding an ALL signature: nothing to reject", r["honest"] == [None, None], f"{r['honest']}")
    for name, got in r["lies"].items():
        test(f"{name}: 0x81 found in PSBT and transaction", all(g and "ANYONECANPAY" in g for g in got), f"{got}")
        page.evaluate("(n) => { window._fn.resetAll(); T.upload(LIES[n]); }", name)
        page.click(STEP2)
        ready = page.evaluate("() => window._fn.psbtAccumulator.length === 1 && !window._fn.intentSnapshot")
        click("#combinePsbt")
        test(f"{name}: Combine rejects it without asking",
             ready and "ANYONECANPAY" in text() and confirms() == [] and final_hex() is None, f"{dialogs}")

    def foreign(edit=""):
        """Rows K (WIF) and K2 (none) and a PSBT for them that was never made with Create; K2 has signed."""
        page.evaluate(
            """() => {
              const F = window._fn, k = window.K = T.key('p2wpkh'), k2 = window.K2 = T.key('p2wpkh');
              T.form([[k, true], [k2, false]]);
              const p = window.P = F.createPsbtFromInputs(F.gatherInputs(), [{ address: T.dest, value: 190000 }], 0, '');
              /*EDIT*/
              if (p.data.inputs[1].witnessUtxo) T.sign(p, 1, k2, 1);
              T.upload(p);
              T.countSigning();
            }""".replace("/*EDIT*/", edit))
        page.click(STEP2)
        return page.evaluate("() => !window._fn.intentSnapshot && !window._fn.isInputSigned(P.data.inputs[0])"
                             " && window._fn.someUtxosHaveWif() && !window._fn.finalTxHex")

    def combine(accept):
        state["accept"] = accept
        click("#combinePsbt")
        state["accept"] = True
        return page.evaluate("() => { T.stopCounting(); return T.signCalls; }")

    ready = foreign()
    calls = combine(False)
    asked = (confirms() or [""])[0]
    test("Combine without Create asks once, with destination, total in, total out and fee",
         ready and len(confirms()) == 1 and f"send 1 output, 190,000 sats:\n#1: 190,000 sats (0.0019 BTC)\n{page.evaluate('() => T.dest')}" in asked
         and "Total in: 200,000 sats" in asked and "Total out: 190,000 sats" in asked and "Fee: 10,000 sats" in asked
         and "only what the added PSBT says" not in asked, f"ready={ready} {dialogs}")
    test("Cancel: no WIF signature, nothing finalized, upload kept",
         calls == 0 and final_hex() is None and "Combine cancelled" in text() and not page.is_visible("#broadcastSection")
         and page.evaluate("() => window._fn.psbtAccumulator.length") == 1, f"calls={calls} {dialogs}")
    ready = foreign()
    calls = combine(True)
    test("Accept: asked only once, WIF signs once, finalized",
         ready and len(dialogs) == 1 and calls == 1 and bool(final_hex()), f"calls={calls} {dialogs}")

    def refused(name, ready, *says):
        """The real Combine, accepting everything it asks: it must refuse before asking or signing."""
        calls = combine(True)
        test(name, ready and calls == 0 and confirms() == [] and len(dialogs) == 1 and final_hex() is None
             and all(x in text() for x in says), f"ready={ready} calls={calls} {dialogs}")

    def outpoint(key):
        return page.evaluate("(k) => window[k].txid + ':0'", key)

    for i, key in ((0, "K"), (1, "K2")):
        ready = foreign(f"p.data.inputs[{i}].witnessUtxo.value = 195000n;")
        refused(f"input {i}: the PSBT's amount disagrees with the page's: refused, nothing signed", ready,
                f"Input #{i + 1} ({outpoint(key)})", "100,000 sats", "195,000 sats")
        ready = foreign(f"p.data.inputs[{i}].nonWitnessUtxo = [k, k2][{i}].prev.toBuffer();"
                        f" p.data.inputs[{i}].witnessUtxo.value = 195000n;")
        refused(f"input {i}: a previous transaction agreeing with the page does not excuse the claim", ready,
                f"Input #{i + 1} ({outpoint(key)})", "100,000 sats", "195,000 sats")
    ready = foreign("p.data.inputs[0].nonWitnessUtxo = k.prev.toBuffer(); delete p.data.inputs[0].witnessUtxo;"
                    " document.querySelectorAll('#utxoContainer [data-utxo] input')[2].value = '195000';")
    refused("a previous transaction disagrees with the page's amount: refused", ready,
            f"Input #1 ({outpoint('K')})", "100,000 sats", "195,000 sats")
    ready = foreign("p.data.inputs[0].witnessUtxo.script = T.key('p2wpkh').pay.output;")
    refused("the PSBT's script disagrees with the page's: refused", ready, f"Input #1 ({outpoint('K')})", "script",
            page.evaluate("() => K.spk"))

    # The disagreement may sit in the second upload only, or between two uploads
    second = ("const q = F.createPsbtFromInputs(F.gatherInputs(), [{ address: T.dest, value: 190000 }], 0, '');"
              " q.data.inputs[0].witnessUtxo.value = 195000n; T.upload(q); ")
    ready = foreign()
    page.evaluate("() => { const F = window._fn; T.stopCounting(); " + second + " T.countSigning(); }")
    ready = ready and page.evaluate("() => window._fn.psbtAccumulator.length") == 2
    refused("only the second upload disagrees with the page: refused", ready, "100,000 sats", "195,000 sats")
    drop_k2 = "document.querySelectorAll('#utxoContainer .remove')[1].click(); T.addRow(T.key('p2wpkh'), false);"
    for name, change in (("witnessUtxo", "q.data.inputs[1].witnessUtxo.value = 195000n;"),
                         ("previous transaction", "q.data.inputs[1].nonWitnessUtxo = K2.prev.toBuffer();"
                                                  " delete q.data.inputs[1].witnessUtxo;")):
        first = "" if name == "witnessUtxo" else "p.data.inputs[1].witnessUtxo.value = 195000n;"
        ready = foreign("window.Q = p.clone(); " + first + drop_k2)
        page.evaluate("() => { const q = Q; " + change + " T.upload(q); }")
        ready = ready and page.evaluate("() => window._fn.psbtAccumulator.length") == 2
        refused(f"no row, two uploads disagree ({name}): refused", ready, f"Input #2 ({outpoint('K2')})",
                "100,000 sats", "195,000 sats")

    # The same after a real Create, on the input the page's key would sign
    def after_create(change):
        page.evaluate("() => { window.K = T.key('p2sh-p2wpkh'); window.K2 = T.key('p2wpkh');"
                      " T.form([[K, true], [K2, false]], 190000); }")
        create()
        ready = page.evaluate("(c) => { const p = T.created(); T.sign(p, 1, K2, 1); new Function('p', c)(p);"
                              " T.upload(p); T.countSigning(); return !!window._fn.intentSnapshot; }", change)
        page.click("#nextToSign")
        return ready

    ready = after_create("p.data.inputs[0].witnessUtxo.value = 195000n;")
    refused("after Create: a returned PSBT with another amount is refused", ready,
            f"Input #1 ({outpoint('K')})", "100,000 sats", "195,000 sats")

    # Agreeing or missing amounts are no disagreement
    both = "p.data.inputs[0].nonWitnessUtxo = K.prev.toBuffer();"
    ready = after_create(both)
    calls = combine(True)
    test("control, after Create: agreeing witnessUtxo and previous transaction: signed and finalized",
         ready and calls == 1 and bool(final_hex()) and not dialogs, f"{calls} {dialogs}")
    for name, change in (
            ("both amounts present and equal", "p.data.inputs[0].nonWitnessUtxo = k.prev.toBuffer();"),
            ("previous transaction only", "p.data.inputs[0].nonWitnessUtxo = k.prev.toBuffer(); delete p.data.inputs[0].witnessUtxo;"),
            ("no amount on the page", "document.querySelectorAll('#utxoContainer [data-utxo] input')[2].value = '';")):
        ready = foreign(change)
        calls = combine(True)
        test(f"control: {name}: accepted", ready and calls == 1 and bool(final_hex()) and len(dialogs) == 1,
             f"ready={ready} {calls} {dialogs}")

    # Create: a wrong typed amount next to the real previous transaction
    page.evaluate("""() => { const k = window.K = T.key('p2sh-p2wpkh'); T.form([[k, true]], 90000);
      window._fn.rawTxCache.set(k.txid, k.prev.toHex());
      document.querySelectorAll('#utxoContainer [data-utxo] input')[2].value = '195000'; T.countSigning(); }""")
    create()
    calls = page.evaluate("() => { T.stopCounting(); return T.signCalls; }")
    test("Create: the row's amount disagrees with the previous transaction: refused, not signed",
         calls == 0 and final_hex() is None and "100,000 sats" in text() and "195,000 sats" in text(), f"{calls} {dialogs}")

    # K2's row goes; an unrelated keyless row keeps the page in Combine mode
    drop_row = "document.querySelectorAll('#utxoContainer .remove')[1].click(); T.addRow(T.key('p2wpkh'), false);"
    foreign(drop_row)
    calls = combine(False)
    test("an amount known only from the PSBT is marked as such",
         calls == 0 and "Fee: 10,000 sats" in text() and "only what the added PSBT says" in text(), text())
    # A claim that contradicts the previous transaction is refused; the totals never use it either way
    ready = foreign(drop_row + "p.data.inputs[1].nonWitnessUtxo = k2.prev.toBuffer(); p.data.inputs[1].witnessUtxo.value = 1n;")
    totals = page.evaluate("() => window._fn.foreignPsbtTotals ? window._fn.foreignPsbtTotals(P) : ''")
    test("a previous transaction in the PSBT gives the amount, not its claim",
         "Fee: 10,000 sats" in totals and "only what" not in totals, totals)
    refused("no row: a claim that contradicts the previous transaction is refused", ready,
            f"Input #2 ({outpoint('K2')})", "100,000 sats", " 1 sats")
    foreign(drop_row + "p.data.inputs[1].nonWitnessUtxo = k2.prev.toBuffer(); delete p.data.inputs[1].witnessUtxo;")
    calls = combine(False)
    test("a previous transaction alone gives the amount in the question",
         calls == 0 and "Fee: 10,000 sats" in text() and "only what" not in text(), text())
    foreign(drop_row + "delete p.data.inputs[1].witnessUtxo;")
    calls = combine(False)
    test("unknown input amount: the fee is said to be unknown",
         calls == 0 and "Fee: unknown" in text() and "no amount for input #2)" in text() and final_hex() is None, text())

    # ----------------------------------------------------------
    section("Signing J. A reset or network switch stops a running Create")
    # ----------------------------------------------------------
    def waiting(kind, count):
        """Exactly `count` requests of this kind are waiting for their answer."""
        for _ in range(60):
            if len(state["held_" + kind]) >= count:
                break
            page.wait_for_timeout(50)
        return len(state["held_" + kind]) == count

    def answer(kind):
        """Answers what is held; a previous transaction gets a 404, which Create tolerates."""
        state["hold_" + kind] = False
        while state["held_" + kind]:
            rt = state["held_" + kind].pop(0)
            rt.fulfill(status=200 if kind == "tip" else 404, content_type="text/plain",
                       headers={"Access-Control-Allow-Origin": "*"}, body=str(state["tip"]))
        page.wait_for_timeout(400)

    def start_create(kind, wif):
        """Click Create on a complete form and stop it at the `kind` request."""
        page.select_option("#network", "testnet")
        page.evaluate("(wif) => T.form([[T.key('p2wpkh'), wif]], 0, T.addManual)", wif)
        page.wait_for_timeout(200)
        ok = page.evaluate("() => window._fn.tipHeight") == state["tip"]
        if kind == "tip":
            page.evaluate("() => { window._fn.tipHeight = null; }")  # makes Create ask for it
        state["held_" + kind].clear()
        state["hold_" + kind] = True
        page.evaluate("() => T.countSigning()")
        click("#createPsbt")
        ok = ok and waiting(kind, 1) and rows() == 1 and wifs() == int(wif) and not dialogs
        state["hold_" + kind] = False  # only Create's own request is held
        return ok and nothing_made() == []

    def nothing_made():
        """Names of everything Create left behind."""
        return page.evaluate("""() => {
          const F = window._fn, shown = id => document.getElementById(id).offsetParent !== null;
          const left = ['lastPsbt', 'finalPsbt', 'finalTxHex', 'createdForm', 'intentSnapshot'].filter(n => F[n]);
          if (T.signCalls) left.push('signed with a WIF');
          ['psbtResult', 'wifSignResult'].forEach(id => {
            if (document.getElementById(id).style.display !== 'none') left.push(id);
          });
          if (!shown('cardCreate') || shown('cardBroadcast')) left.push('broadcast card');
          return left;
        }""")

    test("setup: the hook exposes every Create result",
         page.evaluate("() => ['lastPsbt', 'finalPsbt', 'finalTxHex', 'createdForm', 'intentSnapshot']"
                       ".every(n => n in window._fn)"))
    WHERE = {"tx": "previous transactions", "tip": "the chain height"}
    for kind in ("tx", "tip"):
        for wif in (True, False):
            mode = "WIF" if wif else "keyless"
            for name, leave in (("reset", reset), ("network switch", switch)):
                ready = start_create(kind, wif)
                test(f"setup {mode}, {name}: Create waits for {WHERE[kind]}", ready, f"{dialogs} {nothing_made()}")
                leave()
                page.wait_for_timeout(300)
                left = rows()
                # The user has started over: this must not be created or signed unasked
                page.evaluate("""(wif) => {
                  document.getElementById('outputContainer').innerHTML = '';
                  T.addRow(T.key('p2wpkh'), wif);
                  window._fn.addOutput(null, T.key('p2wpkh').address, 90000);
                  document.querySelector('.tip-preset[data-pct="0"]').click();
                  document.getElementById('feeRate').value = '700';
                  window._fn.updateOutputPercentages();
                }""", wif)
                dialogs.clear()
                answer(kind)
                made = nothing_made()
                test(f"{mode} Create waiting for {WHERE[kind]}, then {name}: nothing made, signed, shown or asked",
                     left == 0 and rows() == 1 and made == [] and not dialogs, f"left={left} made={made} {dialogs}")
                test("the Create button is ready for the new page",
                     page.is_enabled("#createPsbt") and page.text_content("#createPsbt")
                     == ("Sign and review (nothing is sent yet)" if wif else "Create transaction to sign"), page.text_content("#createPsbt"))
            # Control: the same held answer without leaving the page
            ready = start_create(kind, wif)
            answer(kind)
            made = nothing_made()
            want = (["lastPsbt", "finalPsbt", "finalTxHex", "createdForm", "intentSnapshot", "signed with a WIF",
                     "wifSignResult", "broadcast card"] if wif
                    else ["lastPsbt", "createdForm", "intentSnapshot", "psbtResult"])
            test(f"control: {mode} Create waiting for {WHERE[kind]}, no reset: completes",
                 ready and made == want and not dialogs, f"{made} {dialogs}")

    # A new page still empty: the old Create must not complain about its form
    ready = start_create("tx", True)
    reset()
    dialogs.clear()
    answer("tx")
    test("Create waiting for previous transactions, then reset to an empty page: no alert",
         ready and rows() == 0 and nothing_made() == [] and not dialogs, f"{nothing_made()} {dialogs}")

    # Create does not take the status line from a running lookup
    ready = start_lookup("address")
    state["hold"] = False
    page.evaluate("() => T.addManual(T.key('p2wpkh'), false)")
    page.evaluate("() => { document.getElementById('feeRate').value = '700'; }")
    state["hold_tx"] = True
    page.click("#createPsbt")
    ready = ready and waiting("tx", 1)
    test("Create leaves a running lookup's status alone", ready and status().startswith("Looking for coins"), status())
    reset()
    answer("tx")
    release()
    test("that lookup still reports its own cancellation", rows() == 0 and "Search cancelled" in status(), status())

    # A file still being read when the page is reset belongs to the old page
    for leave_page in (True, False):
        page.evaluate("""() => { T.form([[T.key('p2wpkh'), false]]);
          const real = File.prototype.arrayBuffer;
          window.READS = 0;
          File.prototype.arrayBuffer = function () { READS++; return new Promise(r => { window.READ = () => {
            File.prototype.arrayBuffer = real; r(real.call(this)); }; }); }; }""")
        page.click(STEP2)
        page.set_input_files("#psbtFiles", {"name": "old.psbt", "mimeType": "application/octet-stream", "buffer": b"psbt\xff"})
        ready = page.evaluate("() => READS === 1 && window._fn.psbtAccumulator.length === 0")
        if leave_page:
            reset()
        page.evaluate("() => READ()")
        page.wait_for_timeout(200)
        n = page.evaluate("() => window._fn.psbtAccumulator.length")
        if leave_page:
            test("reset while a PSBT file is read: not added to the new page", ready and rows() == 0 and n == 0, f"{n}")
        else:
            test("control: the same slow file without a reset is added", ready and n == 1, f"{n}")

    # ----------------------------------------------------------
    section("Signing K. Cancelling the HD import dialog cancels the import")
    # ----------------------------------------------------------
    def dialog_open():
        return page.is_visible("#hdImportOverlay")

    def open_key(i):
        page.fill("#fetchAddress", w[i]["tpub"])
        page.click("#fetchUtxosBtn")
        page.click(".hd-type-card >> nth=0")

    def labels():
        return page.locator(".utxo-source-label").count()

    for button in ("#hdImportCancel", "#hdImportClose"):
        ready = start_lookup("xpub") and dialog_open() and page.is_disabled("#hdImportGo")
        test(f"setup {button}: import running in the open dialog", ready)
        page.click(button)
        test(f"{button}: closed and reported at once", not dialog_open()
             and status().startswith("Import cancelled") and "Nothing was added." in status(), status())
        release()
        test(f"{button}: the late answer adds nothing", rows() == 0 and labels() == 0
             and status().startswith("Import cancelled") and not dialog_open(), f"{rows()} {status()}")

    # No further addresses are looked up
    start_lookup("xpub")
    page.click("#hdImportCancel")
    release()
    open_key(0)
    page.check("#hdSelectPage")
    page.click("#hdImportGo")
    ready = held(5)
    page.click("#hdImportCancel")
    for _ in range(5):
        release()
    page.wait_for_timeout(400)
    test("cancel during the first batch: the other addresses are never asked for",
         ready and state["held"] == [] and rows() == 0, f"{ready} {len(state['held'])} {rows()}")

    # Cancel while the previous transactions are fetched (nested SegWit only)
    start_lookup("xpub")
    page.click("#hdImportCancel")
    release()
    page.fill("#fetchAddress", hd_wallet("m/49'/1'/0'", "p2sh-p2wpkh")["key"])
    page.click("#fetchUtxosBtn")
    page.click("#hdAddrList input >> nth=0")
    page.click("#hdImportGo")
    ready = held(1) and rows() == 0
    state["hold_tx"] = True
    release()
    ready = ready and waiting("tx", 1) and dialog_open()
    page.click("#hdImportCancel")
    answer("tx")
    test("cancel during the last step: still nothing added",
         ready and rows() == 0 and labels() == 0 and status().startswith("Import cancelled"), f"{ready} {rows()} {status()}")

    # Reopened for another key before the old answer arrives
    ready = start_lookup("xpub")
    page.click("#hdImportCancel")
    open_key(1)
    page.click("#hdAddrList input >> nth=0")
    release()
    test("reopened for another key: the old answer changes nothing", ready and rows() == 0 and dialog_open()
         and status() == "" and page.is_enabled("#hdImportGo")
         and page.text_content("#hdImportGo") == "Import 1 address", f"{rows()} {status()}")
    page.click("#hdImportGo")
    ready = held(1)
    release()
    test("the second key's import completes and closes the dialog itself", ready and rows() == 1 and not dialog_open()
         and status().startswith("Imported 1 coin")
         and page.get_attribute(".utxo-source-label", "data-xpub-source") == w[1]["tpub"], status())

    # Controls: closing a dialog that is not importing says nothing new
    before = status()
    open_key(0)
    page.click("#hdImportCancel")
    test("cancel without an import: rows kept, no message", rows() == 1 and status() == "" and not dialog_open(),
         f"{before} {status()}")
    ready = start_lookup("xpub")
    state["held"].pop()[1].fulfill(status=200, content_type="application/json", body="{}",
                                   headers={"Access-Control-Allow-Origin": "*"})
    page.wait_for_timeout(300)
    kept = ready and dialog_open() and "Could not check: 0/0" in status() and page.is_enabled("#hdImportGo")
    page.click("#hdImportCancel")
    test("failed lookup keeps the dialog open; closing it then keeps the warning",
         kept and not dialog_open() and "Could not check: 0/0" in status(), status())
    state["hold"] = False

    # ----------------------------------------------------------
    section("Signing L. A late broadcast answer leaves the new page alone")
    # ----------------------------------------------------------
    OTHER = "cd" * 32  # some other transaction's id
    LONG = "x" * 5000

    def start_broadcast(tried=False):
        """Create, sign and broadcast a WIF sweep; stop at the POST. Returns (ready, txid).
        `tried`: an earlier POST of the same transaction got a gateway error."""
        page.select_option("#network", "testnet")
        page.evaluate("() => T.form([[T.key('p2wpkh'), true]])")
        click("#createPsbt")
        until_signed()
        sent = page.evaluate("() => window._fn.finalTxHex")
        txid = page.evaluate("(h) => window._bitcoin.Transaction.fromHex(h).getId()", sent) if sent else ""
        state["posts"].clear()
        state["held_post"].clear()
        state["hold_post"] = True
        if tried:
            click("#broadcastTx")
            answer_post((502, "Bad Gateway"))
            page.evaluate("() => { document.getElementById('broadcastResult').textContent = ''; }")
            state["posts"].clear()
        click("#broadcastTx")
        ok = waiting("post", 1) and state["posts"] == [sent] and bool(sent)
        state["hold_post"] = False
        ok = ok and rows() == 1 and wifs() == 1 and not dialogs and result() == ""
        return ok and page.evaluate("() => !!window._fn.intentSnapshot"), txid

    def until_signed():
        """Create finished; a fixed wait is too short on a busy machine. The checks report a miss."""
        for _ in range(100):
            if page.evaluate("() => !!window._fn.finalTxHex"):
                return
            page.wait_for_timeout(100)

    def result():
        return page.text_content("#broadcastResult")

    def answer_post(how):
        rt = state["held_post"].pop(0)
        dialogs.clear()
        if how is None:
            rt.abort()
        else:
            rt.fulfill(status=how[0], content_type="text/plain", body=how[1] or txid_of(state["posts"][-1]),
                       headers={"Access-Control-Allow-Origin": "*"})
        for _ in range(100):  # the answer always ends in a dialog or a result
            if dialogs or result():
                break
            page.wait_for_timeout(100)
        page.wait_for_timeout(400)  # and anything it should not do as well

    def page_state():
        """What the user sees and holds: keys, results, card, button labels."""
        return page.evaluate("""() => { const F = window._fn; return JSON.stringify({
          wifs: [...document.querySelectorAll('#utxoContainer [data-utxo]')].map(r => F.getRowWif(r)),
          rows: document.getElementById('utxoContainer').innerHTML,
          intent: F.intentSnapshot, form: F.createdForm, tx: F.finalTxHex,
          result: document.getElementById('broadcastResult').innerText,
          button: document.getElementById('createPsbt').textContent,
          card: document.getElementById('cardCreate').offsetParent !== null,
        }, (k, v) => typeof v === 'bigint' ? String(v) : v); }""")

    ANSWERS = (
        ("success", (200, None), ("was broadcast",), ("REJECTED", "unknown")),
        ("a 200 with another TXID", (200, OTHER), ("unknown", OTHER), ("was broadcast", "REJECTED")),
        ("a long HTTP 400", (400, "reason " + LONG), ("REJECTED", "reason xxx"), ("was broadcast", "x" * 301)),
        ("a long 200", (200, "reason " + LONG), ("unknown", "reason xxx"), ("was broadcast", "x" * 301)),
        ("HTTP 400", (400, "min relay fee not met"), ("REJECTED", "HTTP 400", "min relay fee not met"),
         ("was broadcast", "unknown")),
        ("a 200 without a TXID", (200, "queued"), ("unknown", "queued"), ("was broadcast", "REJECTED")),
        ("network failure", None, ("unknown", "Failed to fetch"), ("was broadcast", "REJECTED")),
        ("a gateway error", (502, "Bad Gateway"), ("unknown", "HTTP 502"), ("was broadcast", "REJECTED")),
        ("already known", (400, "txn-already-known"), ("is already known to the node",), ("was broadcast", "REJECTED", "unknown")),
        ("spent coins", (400, "bad-txns-inputs-missingorspent"), ("was not accepted: the node says that these coins are already spent, or it does not know them. Another transaction may have spent them, or this one was already sent. Look up this TXID", "HTTP 400", "missingorspent"),
         ("was broadcast", "outcome", "REJECTED", "An earlier attempt")),
        ("HTTP 429", (429, "slow down"), ("was not sent: the server refused the request (HTTP 429)", "slow down"),
         ("was broadcast", "REJECTED", "unknown", "the node", "An earlier attempt")),
        ("HTTP 413", (413, "too big"), ("was not sent: the server refused the request (HTTP 413)", "too big"),
         ("was broadcast", "REJECTED", "unknown", "the node", "An earlier attempt")),
        ("HTTP 408", (408, "Request Timeout"), ("outcome is unknown", "HTTP 408"), ("was broadcast", "REJECTED")),
        ("HTTP 429 after an earlier attempt", (429, "slow down"), ("was not sent: the server refused the request (HTTP 429)", "slow down",
         "An earlier attempt may have gone through. Look up this TXID"), ("was broadcast", "REJECTED", "unknown", "the node")),
    )
    ON_SWITCH = 7  # a network switch takes the same path as a reset, so it gets only the first few
    for name, leave in (("reset", reset), ("network switch", switch)):
        for what, how, says, never in ANSWERS if leave is reset else ANSWERS[:ON_SWITCH]:
            ready, txid = start_broadcast(tried="earlier attempt" in what)
            test(f"setup {what}, {name}: signed transaction sent, answer pending", ready, f"{dialogs} {result()}")
            leave()
            left = rows()
            # The user starts over with another key and gets as far as the Broadcast step
            page.evaluate("""() => {
              document.getElementById('outputContainer').innerHTML = '';
              T.addRow(T.key('p2wpkh'), true);
              window._fn.addOutput(null, T.key('p2wpkh').address, 90000);
              document.querySelector('.tip-preset[data-pct="0"]').click();
              document.getElementById('feeRate').value = '90';
              window._fn.updateOutputPercentages();
            }""")
            click("#createPsbt")
            until_signed()
            before = page_state()
            test(f"setup {what}, {name}: the new page has its own key, intent and transaction",
                 left == 0 and rows() == 1 and wifs() == 1 and result() == "" and not dialogs
                 and page.evaluate("() => !!window._fn.intentSnapshot && !!window._fn.finalTxHex"), f"{left} {dialogs}")
            answer_post(how)
            test(f"{what} after a {name}: the new page keeps its key, intent and empty result",
                 wifs() == 1 and page_state() == before, f"wifs={wifs()} {result()}")
            test(f"{what} after a {name}: the outcome is told once",
                 [t for t, _ in dialogs] == ["alert"] and "before the page was reset" in text()
                 and all(x in text() for x in says) and not any(x in text() for x in never), f"{dialogs}")
            test(f"{what} after a {name}: starts with our transaction's id",
                 txid and text().startswith(f"TXID:\n{txid}\n"), f"{dialogs}")

    # Controls: the same held answers without leaving the page
    for case in (str.lower, str.upper):
        ready, txid = start_broadcast()
        answer_post((200, case(txid)))
        test(f"control: success without a reset ({case.__name__}case answer) shows our TXID and clears keys and intent",
             ready and result() == "Broadcasted TXID:" + txid and rows() == 1 and wifs() == 0 and not dialogs
             and not page.evaluate("() => window._fn.intentSnapshot"), f"{result()} {wifs()} {dialogs}")
    ready, txid = start_broadcast()
    answer_post((200, OTHER))
    test("a 200 with another TXID, no reset: outcome unknown, keys and intent kept",
         ready and "Broadcasted" not in result() and "unknown" in result() and txid in result() and wifs() == 1
         and len(dialogs) == 1 and "unknown" in text() and txid in text()
         and page.evaluate("() => !!window._fn.intentSnapshot && !!window._fn.finalTxHex"), f"{result()} {dialogs}")
    ready, _ = start_broadcast()
    answer_post((400, "min relay fee not met"))
    test("control: HTTP 400 without a reset keeps the keys and shows the reason",
         ready and "min relay fee not met" in result() and wifs() == 1 and len(dialogs) == 1
         and text().startswith("Broadcast rejected by the node (HTTP 400)"), f"{result()} {dialogs}")
    ready, _ = start_broadcast()
    answer_post(None)
    test("control: network failure without a reset keeps the keys",
         ready and result().startswith("TXID:") and "unknown" in result() and wifs() == 1
         and text().startswith("Broadcast may have failed: "), f"{result()} {dialogs}")

    # ----------------------------------------------------------
    section("Signing M. Create uses the form as it is when its waits are over")
    # ----------------------------------------------------------
    for kind in ("tx", "tip"):
        for wif in (True, False):
            page.select_option("#network", "testnet")
            page.evaluate("(wif) => { T.stopCounting(); T.signCalls = 0; window.K = T.key('p2wpkh'); T.form([[K, wif], [T.key('p2wpkh'), wif]], 190000, T.addManual); }", wif)
            page.wait_for_timeout(200)
            if kind == "tip":
                page.evaluate("() => { window._fn.tipHeight = null; }")
            state["held_" + kind].clear()
            state["hold_" + kind] = True
            click("#createPsbt")
            ready = waiting(kind, 1 if kind == "tip" else 2) and rows() == 2 and nothing_made() == []
            page.click("#utxoContainer .remove >> nth=1")
            out_value.fill("80000")
            answer(kind)
            made = page.evaluate("""() => { const F = window._fn; if (!F.intentSnapshot) return null;
              const i = F.intentSnapshot;
              return [i.inputs.map(x => x.hash), i.outs.map(o => o.value), F.formChangedSinceCreate(), !!F.finalTxHex]; }""")
            test(f"row removed and amount changed while waiting for {WHERE[kind]} (WIF: {wif}): the new form is created",
                 ready and made == [[page.evaluate("() => K.txid")], [80000], False, wif] and not dialogs,
                 f"ready={ready} {made} {dialogs}")

    # A Create that fails leaves nothing behind, not even an earlier transaction
    wrong_key = """() => { T.stopCounting(); T.signCalls = 0; const k = T.key('p2wpkh');
      window._fn.addFetchedInput(k.txid, 0, 100000, k.spk, k.address, null, T.key('p2wpkh').kp.toWIF()); }"""
    page.evaluate("() => T.form([])")
    page.evaluate(wrong_key)
    create()
    test("Create that cannot sign keeps no PSBT, intent or form",
         "Could not sign" in text() and nothing_made() == [], f"{nothing_made()} {dialogs}")
    page.evaluate("() => T.form([[T.key('p2wpkh'), true]])")
    create()
    ready = bool(final_hex())
    page.click("#backToCreate")
    page.evaluate(wrong_key)
    create()
    test("a failed Create after a good one: the old transaction cannot be sent without its intent",
         ready and "Could not sign" in text() and nothing_made() == [], f"{ready} {nothing_made()} {dialogs}")

    # ----------------------------------------------------------
    section("Signing O. A row that contradicts its previous transaction is refused")
    # ----------------------------------------------------------
    def edited(kind, wif, edit, known=True):
        """The real Create with one row whose previous transaction the backend knows (or not)."""
        page.select_option("#network", "testnet")
        txid, raw = page.evaluate("""([kind, wif, edit]) => {
          const k = window.K = T.key(kind);
          T.form([[k, wif]], 0, T.addManual);
          const f = document.querySelectorAll('#utxoContainer [data-utxo] input');
          const typed = edit[1] === 'other script' ? T.key(kind).spk : edit[1] === 'uppercase' ? k.txid.toUpperCase() : edit[1];
          if (edit[0] !== null) f[edit[0]].value = typed.replace('TXID', k.txid).replace('CUT', k.txid.slice(1));
          if (edit[2]) f[2].value = edit[2];
          document.getElementById('feeRate').value = '90';
          T.countSigning();
          T.built = 0;
          const proto = window._bitcoin.Psbt.prototype, real = T.realAdd = T.realAdd || proto.addInput;
          proto.addInput = function (...a) { T.built++; return real.apply(this, a); };
          return [k.txid, k.prev.toHex()];
        }""", [kind, wif, edit])
        state["txs"] = {txid: raw} if known else {}
        state["tx_asked"].clear()
        page.wait_for_timeout(50)
        create()
        for _ in range(50):
            if dialogs or page.evaluate("() => T.built") > 0:
                break
            page.wait_for_timeout(100)
        page.wait_for_timeout(100)
        calls, built = page.evaluate("""() => { T.stopCounting(); window._bitcoin.Psbt.prototype.addInput = T.realAdd;
          return [T.signCalls, T.built]; }""")
        return txid, calls, built

    for kind in ("p2wpkh", "p2tr", "p2sh-p2wpkh", "p2pkh"):
        for wif in (True, False):
            for what, edit, says in (
                    ("a higher amount", [2, "195000"], ("the amount is 195,000 sats according to this page",
                                                        "100,000 sats according to the previous transaction")),
                    ("a lower amount", [2, "95000"], ("the amount is 95,000 sats according to this page",)),
                    ("another script", [3, "other script"], ("the script is", "according to the previous transaction")),
                    ("an output index that does not exist", [1, "1"], ("the previous transaction has no output 1",))):
                txid, calls, built = edited(kind, wif, edit)
                vout = edit[1] if edit[0] == 1 else "0"
                test(f"Create, {kind} (WIF: {wif}), {what}: refused, nothing built or signed",
                     calls == 0 and built == 0 and nothing_made() == [] and [t for t, _ in dialogs] == ["alert"]
                     and f"Input #1 ({txid}:{vout})" in text() and "Nothing was signed" in text()
                     and all(x in text() for x in says) and state["tx_asked"] == [txid], f"{calls} {built} {dialogs}")
        _, calls, built = edited(kind, True, [None, None])
        test(f"control: {kind}, true row: created and signed", calls == 1 and built == 1 and not dialogs and bool(final_hex()),
             f"{calls} {built} {dialogs}")
    for kind in ("p2wpkh", "p2tr"):
        _, calls, built = edited(kind, True, [2, "95000"], known=False)
        test(f"control: {kind}, previous transaction not available: Create goes on", calls == 1 and built == 1
             and not dialogs and bool(final_hex()), f"{calls} {built} {dialogs}")

    # Junk after a txid would skip that comparison, yet be signed; an index like 0e1 would be misread
    BAD_TXID = "Input #1: the txid must be exactly 64 characters, 0-9 and a-f, with nothing after it."
    BAD_VOUT = "Input #1: the output index (vout) must be a whole number from 0 to 4294967295, digits only."
    for field, says, values in (
            (0, BAD_TXID, ("TXIDzz", "TXID\u200b", "\u200bTXID", "TXID:0", "TXID 0", "TXIDab", "0xTXID", "CUT", "zCUT", "")),
            (1, BAD_VOUT, ("0zz", "0\u200b", "0:0", "0 1", "0.5", "0x0", "0e1", "-0", "-1", "+0", "4294967296", "99999999999999999999", ""))):
        for value in values:
            for wif in (True, False):
                _, calls, built = edited("p2wpkh", wif, [field, value, "195000"])
                test(f"Create, {'vout' if field else 'txid'} {ascii(value)} (WIF: {wif}): refused, nothing asked, built or signed",
                     dialogs == [("alert", says)] and calls == 0 and built == 0 and nothing_made() == []
                     and state["tx_asked"] == [], f"{calls} {built} {dialogs} {state['tx_asked']}")
    for what, edit in (("uppercase txid", [0, "uppercase"]), ("spaces around the txid", [0, "  TXID "]),
                       ("spaces around the output index", [1, " 0 "])):
        txid, calls, built = edited("p2wpkh", True, edit)
        test(f"control: {what}: created and signed", calls == 1 and built == 1 and not dialogs and bool(final_hex())
             and state["tx_asked"] == [txid], f"{calls} {built} {dialogs}")
        txid, calls, built = edited("p2wpkh", True, edit + ["195000"])
        test(f"{what}: still compared with the previous transaction", calls == 0 and built == 0
             and "the amount is 195,000 sats according to this page" in text(), f"{calls} {built} {dialogs}")
    # Signing these needs the previous transaction, which is stored under the lower-case txid
    for kind in ("p2pkh", "p2sh-p2wpkh"):
        txid, calls, built = edited(kind, True, [0, "uppercase"])
        carried = page.evaluate("() => { const p = window._fn.finalPsbt, u = p && p.data.inputs[0].nonWitnessUtxo;"
                                " return u ? window._bitcoin.Transaction.fromBuffer(u).getId() : null; }")
        test(f"{kind}, uppercase txid: signed, finalized, carries the previous transaction", calls == 1 and built == 1
             and not dialogs and bool(final_hex()) and carried == txid and state["tx_asked"] == [txid],
             f"{calls} {built} {carried} {state['tx_asked']} {dialogs}")
    page.evaluate("() => { const k = window.K = T.key('p2wpkh'); T.form([[k, true]]);"
                  " document.querySelector('#utxoContainer [data-utxo] input').value = k.txid.toUpperCase(); }")
    seen = page.evaluate("() => [window._fn.gatherInputs()[0].txid === K.txid, [...window._fn.outpointsOnPage()][0] === K.txid + ':0']")
    test("an uppercase row is read in lower case, also by the duplicate check", seen == [True, True], f"{seen}")
    _, calls, built = edited("p2wpkh", True, [1, "4294967295"], known=False)
    test("control: the highest output index is accepted", calls == 1 and built == 1 and not dialogs, f"{calls} {built} {dialogs}")
    state["txs"] = {}

    # The check that decides comes after the waits: the row is edited while Create waits
    for kind in ("tx", "tip"):
        for field, says in ((0, BAD_TXID), (1, BAD_VOUT)):
            ready = start_create(kind, True)
            page.evaluate("i => { document.querySelectorAll('#utxoContainer [data-utxo] input')[i].value += 'zz'; }", field)
            answer(kind)
            test(f"row {'vout' if field else 'txid'} edited while Create waits for {WHERE[kind]}: refused, nothing signed",
                 ready and dialogs == [("alert", says)] and nothing_made() == [], f"{ready} {dialogs} {nothing_made()}")
    page.evaluate("() => { T.form([[T.key('p2wpkh'), true], [T.key('p2wpkh'), true]]); T.countSigning();"
                  " document.querySelectorAll('#utxoContainer [data-utxo]')[1].querySelector('input').value += 'zz'; }")
    create()
    test("the second row is named", dialogs == [("alert", BAD_TXID.replace("#1", "#2"))] and nothing_made() == [], f"{dialogs}")

    # Combine finds rows by outpoint, so the key of a malformed row signs nothing
    ready = foreign(" document.querySelectorAll('#utxoContainer [data-utxo] input')[0].value += 'zz';")
    calls = combine(True)
    test("Combine: the key of a row with a malformed txid signs nothing", ready and calls == 0 and final_hex() is None
         and "1 WIF input in step 1 is not in the signed file" in text(), f"{ready} {calls} {dialogs}")

    # The same for an output index that parseInt() would read as 0
    for typed in ("0zz", "0e1", "0.5", ""):
        ready = foreign(f" document.querySelectorAll('#utxoContainer [data-utxo] input')[1].value = '{typed}';")
        calls = combine(True)
        test(f"Combine: the key of a row with output index {typed!r} signs nothing", ready and calls == 0 and final_hex() is None
             and "1 WIF input in step 1 is not in the signed file" in text()
             and f"{page.evaluate('() => K.txid')}:(invalid output index)" in text(), f"{ready} {calls} {dialogs}")
    page.evaluate("() => { const F = window._fn, k = window.K = T.key('p2wpkh'), k2 = window.K2 = T.key('p2wpkh');"
                                   " T.form([[k, true], [k2, false]], 190000); }")
    create()
    page.evaluate("() => { const p = T.created(); T.sign(p, 1, K2, 1); T.upload(p); T.countSigning();"
                  " document.querySelectorAll('#utxoContainer [data-utxo] input')[1].value = '0zz'; }")
    to_broadcast()
    calls = combine(True)
    test("row edited to 0zz after Create: asked about as a change, then reported, nothing signed", calls == 0
         and final_hex() is None and len(confirms()) == 1 and "(invalid output index)" in text(), f"{calls} {dialogs}")
    seen = page.evaluate("() => [...window._fn.outpointsOnPage()][0]")
    test("the duplicate check does not take 0zz for output 0", seen.endswith(":NaN"), seen)

    # bitcoinjs counts from 0 in its own errors: they are shown counted from 1 as well
    page.evaluate("() => { const k = T.key('p2wpkh'), k2 = T.key('p2wpkh'); T.form([[k, false], [k2, false]], 190000); }")
    create()
    page.evaluate("() => T.upload(T.created())")
    to_broadcast()
    combine(True)
    test("Combine, nothing signed: the first input is number 1", "inalize input #1" in text() and "#0" not in text(), f"{dialogs}")

    # Combine: page and PSBT agree with each other, but not with the previous transaction
    page.evaluate("() => window._fn.rawTxCache.clear()")
    cached = " window._fn.rawTxCache.set({0}.txid, {0}.prev.toHex());"
    same_lie = ("p.data.inputs[{0}].witnessUtxo.value = 195000n;"
                " document.querySelectorAll('#utxoContainer [data-utxo]')[{0}].querySelectorAll('input')[2].value = '195000';")
    for i, k in ((0, "k"), (1, "k2")):
        ready = foreign(same_lie.format(i) + cached.format(k))
        refused(f"Combine, input {i}: page and PSBT contradict the fetched transaction: refused", ready,
                f"Input #{i + 1} ({outpoint(k.upper())})", "195,000 sats", "100,000 sats according to the previous transaction")
    ready = foreign(cached.format("k") + cached.format("k2"))
    calls = combine(True)
    test("control: Combine, everything agrees with the fetched transactions: signed", ready and calls == 1
         and bool(final_hex()) and len(dialogs) == 1, f"{calls} {dialogs}")

    # ----------------------------------------------------------
    section("Signing P. Wipe pays the chosen rate: real signed transactions")
    # ----------------------------------------------------------
    def sweep(kinds, dest, rate):
        """All-WIF sweep through the real Create. Returns (fee, real vsize, estimated vsize)."""
        page.select_option("#network", "testnet")
        page.evaluate("""([kinds, dest, rate]) => {
          const F = window._fn;
          T.form([]);
          F.rawTxCache.clear();
          kinds.forEach(kind => { const k = T.key(kind); F.rawTxCache.set(k.txid, k.prev.toHex()); T.addRow(k, true); });
          document.getElementById('feeRate').value = String(rate);
          document.querySelector('.output-address').value = T.key(dest).address;
          document.querySelector('.output-wipe').click();
        }""", [kinds, dest, rate])
        create()
        until_signed()
        return page.evaluate("""n => {
          const F = window._fn;
          if (!F.finalTxHex) return null;
          const tx = window._bitcoin.Transaction.fromHex(F.finalTxHex);
          return [n * 100000 - tx.outs.reduce((s, o) => s + Number(o.value), 0), tx.virtualSize(),
                  F.estimateVsize ? F.estimateVsize() : null];
        }""", len(kinds))

    ALL = ["p2wpkh", "p2sh-p2wpkh", "p2tr", "p2pkh"]
    sets = [([k] * n, f"{n} {k}") for k in ALL for n in (1, 5)] + [
        (["p2pkh uncompressed"], "1 p2pkh uncompressed"), (["p2pkh uncompressed"] * 5 + ["p2tr"], "5 p2pkh uncompressed + 1 p2tr"),
        (ALL, "1 of each"), (ALL * 3, "3 of each"), (["p2pkh"] * 12 + ["p2tr"], "12 p2pkh + 1 p2tr"),
        (["p2wpkh"] * 253, "253 p2wpkh")]
    for kinds, name in sets:
        for dest in ("p2wpkh", "p2tr"):
            for rate in (1, 7) if len(kinds) < 100 else (1,):
                got = sweep(kinds, dest, rate)
                paid = got[0] / got[1] if got else 0
                print(f"    rate {rate}: {name} to {dest}: fee {got and got[0]}, {got and got[1]} vB "
                      f"(estimate {got and got[2]}), {paid:.4f} sat/vB = {paid / rate:.4f} of the rate")
                test(f"{name} to {dest} at {rate} sat/vB: pays the rate, at most 5% more",
                     bool(got) and rate <= paid <= rate * 1.05 and not dialogs, f"{got} {dialogs}")

    # ----------------------------------------------------------
    section("Signing Q. Inputs that a signer returned already finalized")
    # ----------------------------------------------------------
    # Passport Prime finalizes all of its own inputs and keeps their UTXO data ("prime");
    # SeedSigner returns a Taproot input with nothing but its final witness ("bare").
    page.evaluate(r"""() => {
      const F = window._fn, B = window._Buffer, btc = window._bitcoin, ecc = window._ecc;
      const hex = b => B.from(b).toString('hex');
      T.finish = (psbt, i, how) => {
        psbt.finalizeInput(i);
        // A new object: bitcoinjs makes nonWitnessUtxo a property that cannot be deleted.
        if (how === 'bare') {
          psbt.data.inputs[i] = Object.fromEntries(Object.entries(psbt.data.inputs[i]).filter(([f]) => f.startsWith('final')));
        }
        return psbt;
      };
      // One upload: the created PSBT, with inputs `which` signed (and finished) by their own keys.
      T.copy = (which = [], how = 'prime', flag) => {
        const p = T.created();
        which.forEach(i => T.sign(p, i, KS[i], flag === undefined ? (KS[i].type === 'p2tr' ? 0 : 1) : flag));
        if (how !== 'partial') which.forEach(i => T.finish(p, i, how));
        return p;
      };
      // Another transaction with the same coins, finished in the same way.
      T.otherTx = (i) => {
        const p = new btc.Psbt({ network: F.getSelectedNetwork() }), mine = T.created();
        mine.txInputs.forEach((t, n) => p.addInput({ hash: t.hash, index: t.index, sequence: t.sequence, ...mine.data.inputs[n] }));
        p.addOutput({ address: T.key('p2wpkh').address, value: 50000n });
        return T.finish(T.sign(p, i, KS[i], KS[i].type === 'p2tr' ? 0 : 1), i, 'prime').data.inputs[i];
      };
      T.stack = (...items) => B.concat([B.from([items.length]), ...items.map(b => B.concat([B.from([b.length]), B.from(b)]))]);
      T.push = (b) => B.concat([B.from([b.length]), B.from(b)]);
      // Changes the signature in finalized input i.
      T.mapSig = (psbt, i, change) => {
        const inp = psbt.data.inputs[i], ss = inp.finalScriptSig, w = inp.finalScriptWitness;
        if (w) inp.finalScriptWitness = B.concat([B.from([w[0]]), T.push(change(w.slice(2, 2 + w[1]))), B.from(w.slice(2 + w[1]))]);
        else inp.finalScriptSig = B.concat([T.push(change(ss.slice(1, 1 + ss[0]))), B.from(ss.slice(1 + ss[0]))]);
        return psbt;
      };
      // The other S of an ECDSA signature: just as valid, but nodes do not relay it.
      T.highS = (sig) => {
        const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
        const lenR = sig[3], int = B.from((N - BigInt('0x' + hex(sig.slice(6 + lenR, -1)))).toString(16).padStart(66, '0'), 'hex');
        const s = int[1] & 0x80 ? int : int.slice(1);  // above half of N: 32 bytes, after a 0 if the first is 0x80 or more
        const body = B.concat([B.from(sig.slice(2, 4 + lenR)), B.from([2, s.length]), s]);
        return B.concat([B.from([0x30, body.length]), body, B.from(sig.slice(-1))]);
      };
      T.explicitDefault = (sig) => B.concat([B.from(sig), B.from([0])]);
      // finalizedInputProblem() alone, without the checks that Combine makes before it.
      T.problem = (psbt, i) => F.finalizedInputProblem(psbt, btc.Transaction.fromBuffer(psbt.data.getTransaction()), i,
        KS.map(k => ({ script: k.pay.output, value: 100000n })));
      // The keys whose signature in the final transaction is NOT valid, computed here from
      // the coins the test made; also anything but the exact parts of a standard spend.
      T.invalid = (raw) => {
        const tx = btc.Transaction.fromHex(raw), bad = [];
        const scripts = KS.map(k => k.pay.output), values = KS.map(() => 100000n);
        const same = (a, b) => B.compare(B.from(a), B.from(b)) === 0;
        KS.forEach((k, i) => {
          const at = tx.ins[i], wit = at.witness;
          let ok = B.from(at.hash).reverse().toString('hex') === k.txid;
          if (k.type === 'p2tr') {
            ok = ok && !at.script.length && wit.length === 1 && (wit[0].length === 64 || (wit[0].length === 65 && wit[0][64] === 1)) &&
              ecc.verifySchnorr(tx.hashForWitnessV1(i, scripts, values, wit[0].length === 65 ? 1 : 0), k.pay.output.slice(2), wit[0].slice(0, 64));
          } else {
            const cut = at.script[0];  // P2PKH: one push of the signature, one of the key
            const parts = k.type === 'p2pkh' ? [at.script.slice(1, 1 + cut), at.script.slice(2 + cut)] : wit;
            const der = hex(parts[0]), r = der.substr(8, 2 * parts[0][3]), s = der.slice(12 + r.length, -2);
            const rs = B.from([r, s].map(n => BigInt('0x' + n).toString(16).padStart(64, '0')).join(''), 'hex');
            const code = btc.payments.p2pkh({ pubkey: k.pubkey }).output;
            const hash = k.type === 'p2pkh' ? tx.hashForSignature(i, code, 1) : tx.hashForWitnessV0(i, code, 100000n, 1);
            const scriptSig = k.type === 'p2sh-p2wpkh' ? T.push(k.redeem) : [];
            ok = ok && parts.length === 2 && same(parts[1], k.pubkey) && parts[0][parts[0].length - 1] === 1 &&
              (k.type === 'p2pkh' ? !wit.length && at.script.length === 35 + cut && at.script[1 + cut] === 33 : same(at.script, scriptSig)) &&
              ecc.verify(hash, k.pubkey, rs, true);
          }
          if (!ok) bad.push(`${i}:${k.type}`);
        });
        return tx.ins.length === KS.length ? bad : ['input count'];
      };
    }""")

    def build(*kinds):
        """Create through the form. "!" after a kind: its WIF is on the page. Fee 10,000 sats."""
        prevs = page.evaluate("(kinds) => { window.KS = kinds.map(k => Object.assign(T.key(k.replace('!', '')),"
                              " { mine: k.endsWith('!') })); return KS.map(k => [k.txid, k.prev.toHex()]); }", list(kinds))
        state["txs"].update(dict(prevs))
        page.evaluate("() => T.form(KS.map(k => [k, k.mine]), KS.length * 100000 - 10000)")
        create()
        return not text() and page.evaluate("() => T.created().data.inputs.every(i => !window._fn.isInputSigned(i))")

    def combine_uploads(*uploads):
        """Uploads these copies in this order and presses Combine. Returns how often a WIF signed."""
        page.evaluate(f"() => {{ const made = [{', '.join(uploads)}];"
                      " window._fn.psbtAccumulator.length = 0; made.forEach(T.upload); T.countSigning(); }")
        if page.is_visible("#nextToSign"):
            to_broadcast()
        else:
            page.click(STEP2)
        click("#combinePsbt")
        return page.evaluate("() => { T.stopCounting(); return T.signCalls; }")

    def valid():
        return bool(final_hex()) and page.evaluate("(h) => T.invalid(h)", final_hex()) == [] and not dialogs

    def why():
        return f"{page.evaluate('(h) => h && T.invalid(h)', final_hex())} {dialogs}"

    single = ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr")
    ORIGINAL = "T.copy()"
    for kind in single:
        for mine in ("p2wpkh!", "p2tr!"):
            for how in ("prime", "bare"):
                done = f"T.copy([0], '{how}')"
                for name, uploads in (("alone", [done]), ("then the original", [done, ORIGINAL]),
                                      ("after the original", [ORIGINAL, done])):
                    ready = build(kind, mine)
                    calls = combine_uploads(*uploads)
                    test(f"{kind} finalized by the signer ({how}), {name}, {mine[:-1]} WIF signed here: valid transaction",
                         ready and calls == 1 and valid(), f"{ready} {calls} {why()}")
    sent = final_hex()
    state["posts"].clear()
    if sent:
        click("#broadcastTx")
    test("Broadcast sends such a transaction", bool(sent) and state["posts"] == [sent] and not dialogs, f"{dialogs}")

    import itertools
    copies = {"original": ORIGINAL, "finalized": "T.copy([0, 1, 2, 3])", "bare Taproot": "T.copy([3], 'bare')",
              "Core": "T.copy([4, 5], 'partial')"}
    for order in itertools.permutations(copies):
        ready = build(*single, "p2wpkh", "p2tr", "p2sh-p2wpkh!", "p2tr!")
        calls = combine_uploads(*(copies[c] for c in order))
        test(f"eight inputs, {' + '.join(order)}: valid transaction", ready and calls == 2 and valid(), f"{calls} {why()}")

    # A signer may drop everything but the signatures, on every input
    trimmed = ("(() => { const p = T.copy([0, 1]); T.sign(p, 2, KS[2], 1); p.data.inputs = p.data.inputs.map(i =>"
               " Object.fromEntries(Object.entries(i).filter(([f]) => /^final|Sig$/.test(f)))); return p; })()")
    for name, uploads in (("then the original", [trimmed, ORIGINAL]), ("after the original", [ORIGINAL, trimmed])):
        ready = build("p2tr", "p2pkh", "p2wpkh", "p2tr!", "p2sh-p2wpkh!")
        calls = combine_uploads(*uploads)
        test(f"an upload with nothing but signatures, {name}: valid transaction", ready and calls == 2 and valid(), f"{calls} {why()}")
    ready = build("p2tr", "p2wpkh!")
    calls = combine_uploads("T.copy([0], 'bare', 1)", ORIGINAL)
    long_sig = page.evaluate("(h) => h && window._bitcoin.Transaction.fromHex(h).ins[0].witness[0].length", final_hex())
    test("Taproot finalized with explicit SIGHASH_ALL (65 bytes): valid transaction",
         ready and calls == 1 and long_sig == 65 and valid(), f"{calls} {long_sig} {why()}")

    # The same input finished in one copy and only signed in another
    for kind in single:
        for order in (("T.copy([0])", "T.copy([0], 'partial')"), ("T.copy([0], 'partial')", "T.copy([0])")):
            ready = build(kind, "p2wpkh!")
            calls = combine_uploads(*order)
            left = page.evaluate("() => window._fn.finalPsbt ? Object.keys(window._fn.finalPsbt.data.inputs[0]).filter("
                                 "k => !/^(final|(nonW|w)itnessUtxo|unknown)/.test(k)) : null")
            test(f"{kind}: {' and '.join(order)}: valid, no leftover fields",
                 ready and calls == 1 and valid() and left == [], f"{calls} {left} {why()}")
    ready = build("p2wpkh", "p2tr!")
    calls = combine_uploads("T.copy([0, 1])")
    test("a WIF input that arrives finalized is not signed again", ready and calls == 0 and valid(), f"{calls} {why()}")

    def refuses(name, ready, uploads, *needles, calls_allowed=0):
        calls = combine_uploads(*uploads)
        test(name, ready and calls == calls_allowed and final_hex() is None and len(dialogs) == 1
             and all(n in text() for n in needles), f"{ready} {calls} {final_hex()} {dialogs}")

    for kind in single:
        for flag, name in ((0x02, "SIGHASH_NONE (0x02)"), (0x03, "SIGHASH_SINGLE (0x03)"),
                           (0x81, "SIGHASH_ALL|ANYONECANPAY (0x81)")):
            for how in ("prime", "bare"):
                ready = build(kind, "p2wpkh!")
                refuses(f"{kind} finalized ({how}) with {name}: refused, no WIF used", ready,
                        [ORIGINAL, f"T.copy([0], '{how}', {flag})"], "Input #1 (", name)

    # Everything else in that upload is right, so only the signature itself gives it away.
    swap = ("(() => {{ const p = T.copy([0, 1, 2, 3].filter(n => n !== {i})), o = T.otherTx({i}), n = {{}}; for (const f of ['finalScriptSig', 'finalScriptWitness'])"
            " if (o[f]) n[f] = o[f]; p.updateInput({i}, n); return p; }})()")
    for i, kind in enumerate(single):
        ready = build(*single, "p2tr!")
        refuses(f"{kind}: a final signature of another transaction is refused, no WIF used", ready,
                [swap.format(i=i), ORIGINAL], f"Input #{i + 1} (", "not valid for this transaction", "Nothing was signed")

        # Nothing but the final fields, and no other copy: amount and script come from the page
        ready = build(*single, "p2tr!")
        bare = swap.format(i=i).replace("p.updateInput", f"p.data.inputs[{i}] = {{}}; p.updateInput")
        refuses(f"{kind}: the same without UTXO data, uploaded alone", ready, [bare],
                f"Input #{i + 1} (", "not valid for this transaction", "Nothing was signed")

    # The page has a wrong amount from the start (its server lied); the signer signs over the real one.
    for kind in ("p2wpkh", "p2tr"):
        for shown, right in ((100001, False), (100000, True)):
            page.evaluate("([kind, shown]) => { window.KS = [T.key(kind), T.key('p2wpkh')]; T.form(KS.map((k, i) => [k, i === 1]), 180000,"
                          " (k, wif) => window._fn.addFetchedInput(k.txid, 0, wif ? 100000 : shown, k.spk, k.address, null,"
                          " wif ? k.kp.toWIF() : null)); }", [kind, shown])
            create()
            ready = not text() and page.evaluate("() => Number(T.created().data.inputs[0].witnessUtxo.value)") == shown
            real = ("(() => { const p = T.created(); p.data.inputs[0].witnessUtxo = { script: KS[0].pay.output, value: 100000n };"
                    " return T.finish(T.sign(p, 0, KS[0], KS[0].type === 'p2tr' ? 0 : 1), 0, 'bare'); })()")
            if right:
                calls = combine_uploads(real)
                test(f"{kind} without UTXO data, right amount on the page: valid transaction", ready and calls == 1 and valid(),
                     f"{ready} {calls} {why()}")
            else:
                refuses(f"{kind} without UTXO data, wrong amount on the page: refused, no WIF used", ready, [real],
                        "Input #1 (", "not valid for this transaction", "Nothing was signed")

    # Two finished versions of one input, one of them for another transaction: combine() keeps one.
    for kind in single:
        good, bad = "T.copy([0])", swap.format(i=0).replace("[0, 1, 2, 3]", "[]")
        for name, uploads in (("valid one first", [good, bad]), ("valid one last", [bad, good])):
            ready = build(kind, "p2wpkh!")
            calls = combine_uploads(*uploads)
            refused = final_hex() is None and calls == 0 and len(dialogs) == 1 and "not valid for this transaction" in text()
            test(f"{kind} finalized twice, {name}: a valid transaction or a refusal", ready and (refused or (calls == 1 and valid())),
                 f"{ready} {calls} {why()}")

    # Signatures that are valid, but not in a form that is accepted
    for how in ("prime", "bare"):
        for kind in single[:3]:
            ready = build(kind, "p2wpkh!")
            refuses(f"{kind} finalized ({how}) with a high S: refused, no WIF used", ready,
                    [f"T.mapSig(T.copy([0], '{how}'), 0, T.highS)"], "Input #1 (", "not valid for this transaction")
        ready = build("p2tr", "p2wpkh!")
        refuses(f"p2tr finalized ({how}) with 65 bytes ending in 0x00: refused, no WIF used", ready,
                [f"T.mapSig(T.copy([0], '{how}'), 0, T.explicitDefault)"], "Input #1 (", "SIGHASH_DEFAULT (0x00, not valid here)")

    # The same at the function itself: it must not rely on the checks before it.
    # Taproot first: the library cannot sign SIGHASH_SINGLE without an output of the same number.
    ready = build("p2tr", "p2pkh", "p2wpkh", "p2sh-p2wpkh")
    alone = page.evaluate(r"""() => {
      const F = window._fn, B = window._Buffer, btc = window._bitcoin, ecc = window._ecc, out = [];
      const hex = b => B.from(b).toString('hex');
      KS.forEach((k, i) => {
        const add = (name, want, psbt) => out.push([`${k.type} ${name}`, want, T.problem(psbt, i)]);
        add('as signed', null, T.copy([i]));
        add('with SIGHASH_ALL', null, T.copy([i], 'prime', 1));
        for (const [flag, name] of [[2, 'SIGHASH_NONE'], [3, 'SIGHASH_SINGLE'], [0x81, 'SIGHASH_ALL|ANYONECANPAY']]) {
          add(`with ${name}`, name, T.copy([i], 'prime', flag));
        }
        if (k.type === 'p2tr') add('with 65 bytes ending in 0x00', 'SIGHASH_DEFAULT', T.mapSig(T.copy([i]), i, T.explicitDefault));
        else add('with a high S', 'not valid for this', T.mapSig(T.copy([i]), i, T.highS));
      });
      // The high S itself is a good signature: only strict verification refuses it.
      const p = T.mapSig(T.copy([2]), 2, T.highS), w = p.data.inputs[2].finalScriptWitness, sig = w.slice(2, 2 + w[1]);
      const hash = btc.Transaction.fromBuffer(p.data.getTransaction()).hashForWitnessV0(2,
        btc.payments.p2pkh({ pubkey: KS[2].pubkey }).output, 100000n, 1);
      const lenR = sig[3], rs = B.from([sig.slice(4, 4 + lenR), sig.slice(6 + lenR, -1)]
        .map(n => BigInt('0x' + hex(n)).toString(16).padStart(64, '0')).join(''), 'hex');
      const good = [false, true].map(strict => ecc.verify(hash, KS[2].pubkey, rs, strict));
      return { out, high: F.isStrictDerSignature(sig) && good[0] && !good[1] };
    }""")
    test("control: the high S signature is good but for its S", ready and alone["high"])
    for name, want, got in alone["out"]:
        test(f"finalizedInputProblem() alone, {name}: {'no problem' if want is None else 'refused'}",
             got is None if want is None else want in (got or ""), got)

    # Final fields that are empty or hold something else than the coin needs.
    NOT_ITS_KIND = "does not match the kind of output it spends"
    alter = ("(() => {{ const p = T.copy([0]), i = p.data.inputs[0], k = KS[0], B = window._Buffer;"
             " const wit = i.finalScriptWitness, sig = i.finalScriptSig; {js}; return p; }})()")
    for kind, name, js, said in (
            ("p2wpkh", "zero-length witness", "i.finalScriptWitness = B.alloc(0)", "could not be checked (truncated witness)"),
            ("p2wpkh", "witness without items", "i.finalScriptWitness = B.from([0])", NOT_ITS_KIND),
            ("p2tr", "witness without items", "i.finalScriptWitness = B.from([0])", NOT_ITS_KIND),
            ("p2wpkh", "only an empty scriptSig", "delete i.finalScriptWitness; i.finalScriptSig = B.alloc(0)", NOT_ITS_KIND),
            ("p2wpkh", "scriptSig next to the witness", "i.finalScriptSig = T.push(k.pubkey)", "legacy (P2PKH-style) scriptSig"),
            ("p2wpkh", "cut-off witness", "i.finalScriptWitness = wit.slice(0, -1)", "could not be checked"),
            ("p2tr", "signature of 63 bytes", "i.finalScriptWitness = T.stack(wit.slice(2, 65))", "cannot be read"),
            ("p2tr", "annex", "i.finalScriptWitness = T.stack(wit.slice(2), B.from([0x50, 1]))", "not in the way"),
            ("p2tr", "changed signature", "i.finalScriptWitness = B.from(wit); i.finalScriptWitness[40] ^= 1", "not valid for this"),
            ("p2sh-p2wpkh", "no witness", "delete i.finalScriptWitness", NOT_ITS_KIND),
            ("p2sh-p2wpkh", "no scriptSig", "delete i.finalScriptSig", NOT_ITS_KIND),
            ("p2sh-p2wpkh", "extra push in scriptSig", "i.finalScriptSig = B.concat([B.from([1, 7]), sig])", "single key"),
            ("p2pkh", "witness as well", "i.finalScriptWitness = T.stack(B.from([1]))", "not in the way"),
            ("p2pkh", "extra opcode in scriptSig", "i.finalScriptSig = B.concat([B.from([0x51]), sig])", "not in the way")):
        ready = build(kind, "p2wpkh!")
        refuses(f"{kind} finalized with a wrong part ({name}): refused, no WIF used", ready,
                [alter.format(js=js)], "Input #1 (", said)

    # The Coldcard Q defect: signature and key in scriptSig, no witness
    coldcard = ("(() => { const p = T.copy([0]), i = p.data.inputs[0], w = i.finalScriptWitness; i.finalScriptSig = w.slice(1);"
                " delete i.finalScriptWitness; /*DROP*/ return p; })()")
    for name, uploads in (("with UTXO data", [coldcard]),
                          ("without UTXO data", [coldcard.replace("/*DROP*/", "delete i.witnessUtxo;")]),
                          ("without UTXO data, and the original", [coldcard.replace("/*DROP*/", "delete i.witnessUtxo;"), ORIGINAL])):
        ready = build("p2wpkh", "p2wpkh!")
        refuses(f"Coldcard legacy scriptSig {name}: still refused by name", ready, uploads, "Input #1 (", "Coldcard Q auto-finalize bug")

    ready = build("p2wpkh", "p2wpkh!")
    refuses("a finalized input with another amount in the PSBT is refused", ready,
            [alter.format(js="i.witnessUtxo = { script: i.witnessUtxo.script, value: 99999n }"), ORIGINAL], "Input #1 (", "99,999 sats")

    # Nobody signed one of the inputs: the message of bitcoinjs, counted from 1
    for kind, said in (("p2wpkh", "Can not finalize input #2"), ("p2tr", "Can not finalize taproot input #2")):
        ready = build("p2tr", kind, "p2wpkh!")
        refuses(f"unsigned {kind} next to a finalized input: refused", ready, ["T.copy([0], 'bare')", ORIGINAL], said, calls_allowed=1)
        ready = build(kind)
        refuses(f"nothing signed at all ({kind}): refused", ready, [ORIGINAL], said.replace("#2", "#1"))

    # No row and no original: neither the fee nor the signature can be checked
    for kind in single:
        ready = build(kind)
        page.evaluate("() => { window.BARE = T.copy([0], 'bare'); window._fn.resetAll(); window._fn.rawTxCache.clear(); }")
        refuses(f"{kind}: finalized input without any amount or script: refused", ready, ["BARE"],
                "Input #1 (", "Add the unsigned PSBT")

    ready = build("p2tr", "p2wpkh!")
    page.evaluate("() => { window.ONLY = T.copy([0], 'bare'); ONLY.data.inputs[1] = {}; }")
    calls = combine_uploads("ONLY")
    test("no UTXO data on a WIF input either, without the original: taken from the page, valid transaction",
         ready and calls == 1 and valid(), f"{ready} {calls} {why()}")
    ready = build("p2tr", "p2wpkh!")
    page.evaluate("() => { window.ONLY = T.copy([0], 'bare'); ONLY.data.inputs[1] = {}; document.querySelectorAll('#utxoContainer [data-utxo]')[1].remove(); }")
    refuses("the same when the page does not know that coin: refused", ready, ["ONLY"],
            "Input #1 (", "of every input", "Add the unsigned PSBT")

    # A script this page cannot verify: refused, as before
    ready = page.evaluate("""() => {
      const F = window._fn, btc = window._bitcoin, k = T.key('p2wpkh'), network = F.getSelectedNetwork();
      F.resetAll();
      const wsh = btc.payments.p2wsh({ redeem: btc.payments.p2pk({ pubkey: k.pubkey, network }), network });
      const p = window.WSH = new btc.Psbt({ network });
      p.addInput({ hash: k.txid, index: 0, witnessUtxo: { script: wsh.output, value: 100000n }, witnessScript: wsh.redeem.output });
      p.addOutput({ address: k.address, value: 90000n });
      p.signInput(0, k.kp).finalizeInput(0);
      return !!p.data.inputs[0].finalScriptWitness;
    }""")
    refuses("P2WSH finalized by the signer: refused, with what to do", ready, ["WSH"], "Input #1 (", "signed but not finalized")
    page.evaluate("() => window._fn.resetAll()")

    # ----------------------------------------------------------
    section("Signing N. A network event without a change cancels nothing")
    # ----------------------------------------------------------
    same = "() => document.getElementById('network').dispatchEvent(new Event('change'))"
    ready = start_lookup("address")
    page.evaluate(same)
    release()
    state["hold"] = False
    test("same network announced again: the lookup completes", ready and rows() == 1 and "Added" in status(), status())
    dialogs.clear()
    page.evaluate(same)
    test("same network announced again with rows: not asked, not cleared", rows() == 1 and not dialogs, f"{rows()} {dialogs}")
    ready = start_create("tip", True)
    page.evaluate(same)
    answer("tip")
    test("same network announced again: a running Create completes",
         ready and bool(final_hex()) and not dialogs, f"{nothing_made()} {dialogs}")
    dialogs.clear()
    state["accept"] = False
    if page.is_visible("#backToCreate"):
        page.click("#backToCreate")
    page.select_option("#network", "mainnet")
    state["accept"] = True
    test("declined switch: asked, network and rows kept", len(confirms()) == 1 and rows() == 1
         and page.input_value("#network") == "testnet" and bool(final_hex()), f"{dialogs}")
    page.context.close()

    # The real page load: detectServer() announces its network after the user has begun
    for early in (True, False):
        ctx = browser.new_context()
        load = ctx.new_page()
        load.add_init_script("window.__TEST_MODE__ = true;")
        # The page gives /api/health two seconds. On a busy machine the steps below can take
        # longer; detection then ends by itself, before the lookup or before it is answered.
        load.add_init_script("""{ const limit = AbortSignal.timeout.bind(AbortSignal);
          AbortSignal.timeout = ms => limit(ms === 2000 ? 60000 : ms); }""")
        health, lookups, asked = [], [], []
        on_dialog(load, lambda d: (asked.append(d.message), d.accept()))

        def load_route(rt, req):
            if req.url.endswith("/api/health"):
                health.append(rt)
            elif req.url.endswith("/utxo"):
                lookups.append(rt)
            elif req.url.startswith(base.rsplit("/", 1)[0]):
                rt.continue_()
            else:
                rt.abort()

        load.route("**/*", load_route)
        load.goto(base)
        load.wait_for_function("() => window._fn")
        if early:
            load.select_option("#network", "testnet")
        load.evaluate(SIGNING_HELPERS_JS)
        load.fill("#fetchAddress", load.evaluate("() => T.key('p2wpkh').address"))
        load.click("#fetchUtxosBtn")
        load.wait_for_timeout(500)
        ready = len(health) == 1 and lookups == [] and not load.evaluate("() => window._fn.networkDetected")
        health[0].fulfill(status=404, body="")
        load.wait_for_function("() => window._fn.networkDetected")
        for _ in range(100 if early else 5):
            if lookups:
                break
            load.wait_for_timeout(100)
        ready = ready and len(lookups) == (1 if early else 0)
        for rt in lookups:
            rt.fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"},
                       body=json.dumps([{"txid": "e2" * 32, "vout": 0, "value": 100000}]))
        try:  # the lookup has ended, one way or the other
            load.wait_for_function("() => !/^(Looking for .*coins|$)/.test(document.getElementById('fetchStatus').textContent)", timeout=10000)
        except PlaywrightTimeoutError:
            pass  # the checks report it
        load.wait_for_timeout(400)  # and anything it should not do as well
        n, said = load.locator("#utxoContainer [data-utxo]").count(), load.text_content("#fetchStatus")
        ready = ready and load.input_value("#network") == "testnet" and not asked
        if early:
            test("detection confirms the network already chosen: the early lookup completes", ready and n == 1, f"{ready} {n} {said}")
        else:
            test("detection switches the network: the early lookup is cancelled",
                 ready and n == 0 and "cancelled" in said, f"{ready} {n} {said}")
        ctx.close()


def large_sections(browser, base):
    """Many coins: previous-transaction lookups, what Create refuses, size limits."""
    # tx(txid, n) answers the n-th request for one previous transaction with
    # (status, headers, body), or None to leave it waiting in `held`.
    srv = {"tx": lambda txid, n: (404, {}, "Transaction not found"), "txs": {}, "asked": [], "held": [], "utxo": {},
           "hold_post": False, "posts": [], "hold_tip": False, "held_tip": [], "hold_utxo": False, "held_utxo": []}
    dialogs: list[tuple[str, str]] = []
    accept = [True]

    def route(rt, req):
        """Hermetic: only the local static server is real."""
        url = req.url
        cors = {"Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "Retry-After"}
        if req.method == "POST" and url.endswith("/tx"):
            srv["posts"].append((req.post_data, rt))
            if srv["hold_post"]:
                return None
            return rt.fulfill(status=200, content_type="text/plain", headers=cors, body=txid_of(req.post_data))
        if srv["hold_tip"] and url.startswith("http://127.0.0.1:9/") and url.endswith("/blocks/tip/height"):
            srv["held_tip"].append(rt)  # the user's own node, answered later
            return None
        if url.endswith("/blocks/tip/height"):
            return rt.fulfill(status=200, content_type="text/plain", body="900000", headers=cors)
        if "/tx/" in url and url.endswith("/hex"):
            txid = url.split("/tx/")[1].split("/")[0]
            srv["asked"].append((txid, time.monotonic()))
            answer = srv["tx"](txid, sum(t == txid for t, _ in srv["asked"]))
            if answer is None:
                srv["held"].append((txid, rt))
                return None
            return rt.fulfill(status=answer[0], content_type="text/plain", headers={**cors, **answer[1]}, body=answer[2])
        if "/address/" in url and url.endswith("/utxo"):
            address = url.split("/address/")[1].split("/")[0]
            srv["asked"].append((address, time.monotonic()))
            if srv["hold_utxo"]:
                srv["held_utxo"].append(rt)
                return None
            status, body = srv["utxo"].get(address, (200, "[]"))
            return rt.fulfill(status=status, content_type="application/json", headers=cors, body=body)
        if url.startswith(base.rsplit("/", 1)[0]) or url.startswith(("data:", "blob:")):
            return rt.continue_()
        return rt.abort()

    def open_page(offline=False, **device):
        page = browser.new_context(**device).new_page()
        page.add_init_script("window.__TEST_MODE__ = true;" + ("window.__OFFLINE_BUILD__ = true;" if offline else ""))

        def record(d):
            dialogs.append((d.type, d.message))
            d.accept() if accept[0] else d.dismiss()
        on_dialog(page, record)
        page.route("**/*", route)
        page.goto(base)
        page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
        page.select_option("#network", "testnet")
        page.evaluate(SIGNING_HELPERS_JS)
        page.evaluate("""() => {
          window._fn.txRetryUnit = 1;  // no effect on code without it
          const F = window._fn, B = window._Buffer, btc = window._bitcoin;
          // `count` coins of one key, each from its own transaction; index `vout` pays the key.
          T.coins = (kind, count, vout = 0, value = 100000) => {
            const k = T.key(kind), out = [];
            for (let i = 0; i < count; i++) {
              const prev = new btc.Transaction();
              prev.version = 2;
              const id = B.alloc(32, 7);
              id.writeUInt32LE(i + 1, 0);
              prev.addInput(id, T.salt = (T.salt || 0) + 1);
              for (let v = 0; v < vout; v++) prev.addOutput(k.pay.output, 55555n);
              prev.addOutput(k.pay.output, BigInt(value));
              out.push({ ...k, prev, txid: prev.getId(), vout, value });
            }
            return out;
          };
          T.addCoin = (k, wif) => F.addFetchedInput(k.txid, k.vout, 100000, k.spk, k.address, null, wif ? k.kp.toWIF() : null);
          // The Create form for these coins: everything to one address with Wipe, 1 sat/vB, no tip.
          T.sweep = (coins, wif, add = T.addCoin) => {
            F.resetAll();
            document.querySelector('.tip-preset[data-pct="0"]').click();
            coins.forEach(k => add(k, wif));
            document.querySelector('#outputContainer .output-address').value = T.key('p2wpkh').address;
            document.getElementById('feeRate').value = '1';
            F.updateOutputPercentages();
            F.updateStepLayout();
            return coins.map(k => [k.txid, k.prev.toHex()]);
          };
        }""")
        return page

    page = open_page()

    def text():
        return "\n".join(m for _, m in dialogs)

    def sweep(coins_js, wif=False, add="T.addCoin", on=None):
        """Fill the form; the mocked server knows every coin's transaction. Returns the txids."""
        made = (on or page).evaluate(f"() => T.sweep(window.COINS = {coins_js}, {json.dumps(wif)}, {add})")
        srv["txs"] = dict(made)
        srv["tx"] = lambda txid, n: (200, {}, srv["txs"][txid])
        srv["asked"].clear()
        srv["held"].clear()
        dialogs.clear()
        accept[0] = True
        return [txid for txid, _ in made]

    def asked():
        return [t for t, _ in srv["asked"]]

    def create(on=None, limit=20000):
        """The real Create button; waits until the click has been dealt with."""
        p = on or page
        p.evaluate("() => T.countSigning()")
        p.click("#createPsbt")
        p.wait_for_timeout(150)
        p.wait_for_function("() => !document.getElementById('createPsbt').disabled", timeout=limit)
        p.wait_for_timeout(150)

    def made(on=None):
        """What Create left: signatures asked for, unsigned PSBT, final transaction."""
        return (on or page).evaluate("() => [T.signCalls, !!window._fn.lastPsbt && !window._fn.finalTxHex, !!window._fn.finalTxHex]")

    NOTHING, UNSIGNED = [0, False, False], [0, True, False]

    # ----------------------------------------------------------
    section("Large A. Create asks only for the previous transactions it needs")
    # ----------------------------------------------------------
    MIX = "['p2wpkh', 'p2tr', 'p2pkh', 'p2sh-p2wpkh'].flatMap(t => T.coins(t, 1))"
    ids = sweep(MIX)
    create()
    test("looked-up coins: asked for P2PKH and nested SegWit only", sorted(asked()) == sorted(ids[2:]), f"{asked()} {ids}")
    ids = sweep(MIX, True)
    create()
    test("with their keys here: for P2WPKH as well, not for Taproot", sorted(asked()) == sorted(ids[:1] + ids[2:]), f"{asked()} {ids}")
    test("P2WPKH, P2TR, P2PKH and nested SegWit keys sign together", made() == [4, False, True] and not dialogs,
         f"{made()} {dialogs}")
    page.evaluate("() => { const k = T.coins('p2wpkh', 1)[0], t = T.coins('p2tr', 1)[0]; window.TYPED = [k, t]; }")
    ids = sweep("TYPED", True, "T.addManual")
    create()
    test("the same native coins typed by hand: asked for, to compare them", sorted(asked()) == sorted(ids)
         and made() == [2, False, True], f"{asked()} {made()} {dialogs}")
    fields = page.evaluate("""() => {
      const of = () => { const row = document.querySelector('#utxoContainer [data-utxo]');
        return [...row.querySelectorAll('input')].slice(0, 4).map(i => i.type !== 'hidden' && !i.readOnly); };
      T.sweep(T.coins('p2wpkh', 1), false); const looked = of();
      T.sweep(T.coins('p2wpkh', 1), false, T.addManual); return [looked, of()]; }""")
    test("txid, index, amount and script of a looked-up row cannot be typed; those of a manual row can",
         fields == [[False] * 4, [True] * 4], f"{fields}")

    address = page.evaluate("() => { window._fn.resetAll(); return T.key('p2wpkh').address; }")
    srv["utxo"] = {address: (200, json.dumps([{"txid": f"{i + 1:064x}", "vout": 0, "value": 1000} for i in range(700)]))}
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    srv["asked"].clear()
    page.fill("#fetchAddress", address)
    page.click("#fetchUtxosBtn")
    page.wait_for_function("() => document.getElementById('fetchStatus').textContent.startsWith('Added')", timeout=15000)
    page.wait_for_timeout(300)
    test("address with 700 native SegWit coins: one request in all",
         asked() == [address] and page.text_content("#fetchStatus") == "Added 700 coins.", f"{len(asked())}")

    # ----------------------------------------------------------
    section("Large B. 700 lookups: six at a time, with progress, once")
    # ----------------------------------------------------------
    ids = sweep("T.coins('p2sh-p2wpkh', 700)")
    served = set(ids[:100])
    srv["tx"] = lambda txid, n: (200, {}, srv["txs"][txid]) if txid in served else None
    page.evaluate("() => T.countSigning()")
    page.click("#createPsbt")
    for _ in range(100):
        if len(asked()) >= 106:
            break
        page.wait_for_timeout(50)
    page.wait_for_timeout(300)
    label = page.text_content("#createPsbt")
    test("six wait at the same time, never more", len(srv["held"]) == 6 and len(asked()) == 106, f"{len(srv['held'])} {len(asked())}")
    test("the button counts the coins", label == "Checking coins: 100 of 700", label)
    page.evaluate("() => document.getElementById('createPsbt').onclick()")
    page.wait_for_timeout(200)
    test("a second Create cannot start meanwhile", page.is_disabled("#createPsbt") and len(asked()) == 106, f"{len(asked())}")
    srv["tx"] = lambda txid, n: (200, {}, srv["txs"][txid])
    for txid, rt in srv["held"]:
        rt.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body=srv["txs"][txid])
    page.wait_for_function("() => window._fn.lastPsbt", timeout=60000)  # 600 answers from this process
    page.wait_for_timeout(200)
    test("each is asked for once, then the PSBT is there and the button is back",
         sorted(asked()) == sorted(ids) and made() == UNSIGNED and not dialogs
         and page.text_content("#createPsbt") == "Create transaction to sign" and page.is_enabled("#createPsbt"), f"{len(asked())} {made()} {dialogs}")

    ids = sweep("T.coins('p2sh-p2wpkh', 40)")
    srv["tx"] = lambda txid, n: None
    page.click("#createPsbt")
    page.wait_for_timeout(400)
    ready = len(asked()) == 6
    page.evaluate("() => window._fn.resetAll()")
    free = page.is_enabled("#createPsbt") and page.text_content("#createPsbt") == "Create transaction to sign"
    page.wait_for_timeout(400)
    test("reset during the lookups: stops at once, says nothing, the button is free",
         ready and free and len(asked()) == 6 and not dialogs and made() == NOTHING, f"{ready} {free} {len(asked())} {dialogs}")
    for _, rt in srv["held"]:  # Playwright complains about routes left open
        try:
            rt.abort()
        except Exception:
            pass  # the page already dropped the request

    ids = sweep("T.coins('p2sh-p2wpkh', 1050)")
    served = set(ids[:1000])
    srv["tx"] = lambda txid, n: (200, {}, srv["txs"][txid]) if txid in served else None
    page.click("#createPsbt")
    try:
        page.wait_for_function("() => /^Checking coins: 1,000 /.test(document.getElementById('createPsbt').textContent)", timeout=30000)
    except Exception:
        pass  # the check below shows the label
    label = page.text_content("#createPsbt")
    test("the coin counts have thousands separators", label == "Checking coins: 1,000 of 1,050", label)
    page.evaluate("() => window._fn.resetAll()")
    for _, rt in srv["held"]:  # Playwright complains about routes left open
        try:
            rt.fulfill(status=404, headers={"Access-Control-Allow-Origin": "*"}, body="Transaction not found")
        except Exception:
            pass  # the reset aborted it
    srv["held"].clear()

    # ----------------------------------------------------------
    section("Large C. Failed lookups: repeated, slowed down, given up")
    # ----------------------------------------------------------
    ids = sweep("T.coins('p2pkh', 1)", True)
    srv["tx"] = lambda txid, n: (500, {}, "busy") if n < 4 else (200, {}, srv["txs"][txid])
    create()
    test("three failures, then an answer: signed", len(asked()) == 4 and made() == [1, False, True] and not dialogs, f"{asked()} {dialogs}")
    for name, answer, times in (("always failing", (503, {}, "busy"), 4), ("not found", (404, {}, "Transaction not found"), 1),
                                ("not a transaction", (200, {}, "<html>"), 1)):
        sweep("T.coins('p2pkh', 1)", True)
        srv["tx"] = lambda txid, n, answer=answer: answer
        create()
        test(f"{name}: asked {times} time(s), then refused", len(asked()) == times and made() == NOTHING
             and [t for t, _ in dialogs] == ["alert"] and "Input #1" in text() and "Try again" in text(), f"{asked()} {made()} {dialogs}")
    ids = sweep("T.coins('p2pkh', 12)", True)
    srv["tx"] = lambda txid, n: ((429, {"Retry-After": "2"}, "slow down") if txid == ids[0] and n == 1
                                 else (200, {}, srv["txs"][txid]))
    create()
    first = srv["asked"][0][1]
    late = [t for t in srv["asked"][6:] if t[1] - first > 1.8]
    test("HTTP 429 with Retry-After 2: nothing more is asked for two seconds, then all of it",
         len(asked()) == 13 and len(late) >= 6 and made() == [12, False, True], f"{len(asked())} {len(late)} {made()} {dialogs}")
    pauses = page.evaluate("""() => { const p = window._fn.txRetryPause; window._fn.txRetryUnit = 1000;
      const r = [p(1, null), p(2, null), p(3, ''), p(1, '7'), p(1, '3600'), p(2, 'nonsense'),
                 p(1, new Date(Date.now() + 9000).toUTCString()), p(1, new Date(Date.now() + 9e6).toUTCString())];
      window._fn.txRetryUnit = 1; return r; }""")
    test("pauses: 1, 2 and 4 s, or Retry-After up to 30 s", pauses[:6] == [1000, 2000, 4000, 7000, 30000, 2000]
         and 7000 < pauses[6] <= 9000 and pauses[7] == 30000, f"{pauses}")
    sweep("T.coins('p2pkh', 100)", True)
    srv["tx"] = lambda txid, n: (500, {}, "down")
    create()
    test("server down: given up after the first few of 100 coins", len(asked()) <= 48 and made() == NOTHING
         and "100 legacy coins" in text(), f"{len(asked())} {dialogs}")

    # ----------------------------------------------------------
    section("Large D. No legacy coin without its previous transaction")
    # ----------------------------------------------------------
    # A hardware wallet's coin: complete key origin, and no claim that software signs.
    ORIGIN = """(k) => { window._fn.addFetchedInput(k.txid, k.vout, 100000, k.spk, k.address,
      { xpub: '', path: "m/44'/1'/0'/0/0", pubkey: window._Buffer.from(k.pubkey).toString('hex'), xfp: 'aabbccdd' });
      document.getElementById('softwareSignerOverride').checked = false; }"""
    for wif in (True, False):
        ids = sweep("[...T.coins('p2wpkh', 1), ...T.coins('p2pkh', 5)]", wif, "T.addCoin" if wif else ORIGIN)
        srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
        create()
        test(f"five P2PKH coins without it (WIF: {wif}): refused by number, nothing built",
             made() == NOTHING and [t for t, _ in dialogs] == ["alert"] and text() ==
             "5 legacy coins (addresses starting with m or n) cannot be signed without their previous transactions, and those could not "
             "be fetched: Input #2, Input #3, Input #4 and 2 more.\n\nNothing was created. Try again in a moment. "
             "If it keeps failing, remove these coins and sweep them later.", f"{made()} {dialogs}")
    # The words fit the number, the kind of coin and the network
    for net in ("mainnet", "testnet"):
        page.select_option("#network", net)
        for kinds, says in ((["p2pkh"], ("1 legacy coin (its address starts with 1) cannot", "1 legacy coin (its address starts with m or n) cannot")),
                            (["p2sh"] * 2, ("2 coins (addresses starting with 3) cannot", "2 coins (addresses starting with 2) cannot")),
                            (["p2pkh", "p2sh"], ("2 coins cannot",) * 2)):
            # The key does not belong to the P2SH coin, so its kind stays unknown
            sweep(json.dumps(kinds) + """.flatMap(t => t === 'p2pkh' ? T.coins(t, 1)
              : T.coins('p2sh-p2wpkh', 1).map(k => ({ ...k, kp: T.key('p2wpkh').kp })))""", True)
            srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
            create()
            nested = ("\n\nA nested SegWit coin (its address starts with %s) does not need its previous transaction if you enter its private "
                      "key (WIF) in its row, or add it with the wallet's %s instead of its address.") % (("3", "ypub") if net == "mainnet" else ("2", "upub"))
            later = "remove this coin and sweep it later." if len(kinds) == 1 else "remove these coins and sweep them later."
            test(f"{net}, {kinds}: said correctly", made() == NOTHING and text().startswith(says[net == "testnet"])
                 and ("its previous transaction, and that could" if len(kinds) == 1 else "their previous transactions, and those could") in text()
                 and (nested in text()) is ("p2sh" in kinds) and "txindex" not in text()
                 and "If it keeps failing, " + later in text(), f"{dialogs}")
    page.select_option("#network", "testnet")
    page.evaluate("() => window._fn.setBackendOverride('testnet', 'http://127.0.0.1:9/api')")
    sweep("T.coins('p2pkh', 1)", True)
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    create()
    test("your own node: the message names txindex", made() == NOTHING and text().endswith("If it keeps failing, your node needs txindex=1.")
         and "sweep it later" not in text(), f"{dialogs}")
    sweep("T.coins('p2pkh', 1)")
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    create()
    test("your own node: so does the question", made() == UNSIGNED and [t for t, _ in dialogs] == ["confirm"] and text().endswith(
         "Go back and try again in a moment (safer), or go ahead anyway. If it keeps failing, your node needs txindex=1."), f"{dialogs}")
    page.evaluate("() => window._fn.setBackendOverride('testnet', null)")
    sweep("T.coins('p2sh-p2wpkh', 1)", True)
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    create()
    test("control: nested SegWit with its key is signed without it", made() == [1, False, True] and not dialogs, f"{made()} {dialogs}")
    # The two ways out that the message names
    sweep("T.coins('p2sh-p2wpkh', 1)")
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    page.evaluate("""() => { document.querySelector('#utxoContainer .wif-toggle').click();
      const i = document.querySelector('#utxoContainer .wif-key'); i.value = COINS[0].kp.toWIF(); i.dispatchEvent(new Event('input')); }""")
    create()
    test("nested SegWit by address, its WIF typed in the row: signed without it", made() == [1, False, True] and not dialogs, f"{made()} {dialogs}")
    upub = page.evaluate("""() => { window._fn.resetAll(); const v = window.__vendor, B = window._Buffer, F = window._fn;
      const node = v.BIP32Factory(v.ecc).fromSeed(B.alloc(32, 9), window._bitcoin.networks.testnet).derivePath("m/49'/1'/0'").neutered();
      const raw = B.from(v.bs58check.decode(node.toBase58())); B.from('044a5262', 'hex').copy(raw);
      return [v.bs58check.encode(raw), F.pubkeyToAddress(B.from(node.derive(0).derive(0).publicKey), 'p2sh-p2wpkh', F.getSelectedNetwork())]; }""")
    srv["utxo"] = {upub[1]: (200, json.dumps([{"txid": "ab" * 32, "vout": 0, "value": 100000, "status": {"confirmed": True}}]))}
    page.fill("#fetchAddress", upub[0])
    page.click("#fetchUtxosBtn")
    page.click("#hdAddrList input >> nth=0")
    page.click("#hdImportGo")
    page.wait_for_selector("#utxoContainer [data-utxo]", state="attached")
    page.wait_for_timeout(300)
    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = false; document.querySelector('#utxoContainer .xpub-xfp').value = 'aabbccdd'; "
                  "document.querySelector('#utxoContainer .xpub-xfp').dispatchEvent(new Event('input')); "
                  "document.querySelector('#outputContainer .output-address').value = T.key('p2wpkh').address; document.querySelector('.tip-preset[data-pct=\"0\"]').click(); "
                  "document.getElementById('feeRate').value = '1'; window._fn.updateOutputPercentages(); }")
    dialogs.clear()
    create()
    test("nested SegWit by upub: created without it", made() == UNSIGNED and not dialogs, f"{made()} {dialogs}")
    srv["utxo"] = {}
    for wif in (True, False):  # with a key that is not this coin's, or with none
        sweep("T.coins('p2sh-p2wpkh', 1)" + (".map(k => ({ ...k, kp: T.key('p2wpkh').kp }))" if wif else ""), wif)
        srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
        accept[0] = False
        create()
        test(f"P2SH of unknown kind without it (WIF: {wif}): {'refused' if wif else 'asked'}, with the way out",
             made() == NOTHING and [t for t, _ in dialogs] == ["alert" if wif else "confirm"] and "nested SegWit" in text(), f"{made()} {dialogs}")
    away = open_page(offline=True)
    for wif in (True, False):
        sweep("T.coins('p2pkh', 2)", wif, "T.addCoin" if wif else ORIGIN, on=away)
        away.evaluate("() => document.querySelector('.locktime-preset[data-mode=none]').click()")
        create(away)
        way = ("1. On the online page, add every coin by its address. Never enter a private key there. Remove any coin there that is not entered here. "
                 "Enter the destination address and the fee rate there.\n2. Tick \"Inputs with no private key and no key "
                 "origin will be signed by a software wallet\u2026\", click \"Create transaction to sign\" and download the file.\n3. Back on this offline page, open step 2 "
                 "(Send), add the file and click \"Sign and review\"." if wif else "1. On the online page, add every coin by hand with the details you entered here. Enter the destination address and the fee rate there. Then click "
                 "\"Create transaction to sign\" and download the file.\n2. Sign that file with your wallet.\n3. Open step 2 (Send) there or on this offline page, add the signed file and click \"Combine signatures and review\".")
        test(f"offline build, P2PKH (WIF: {wif}): refused, sends the user online", made(away) == NOTHING and not asked()
             and text() ==
             "2 legacy coins (addresses starting with m or n) cannot be signed without their previous transactions, which this offline "
             "build cannot look up: Input #1, Input #2.\n\nNothing was created.\n\n" + way, f"{made(away)} {dialogs}")
    sweep("T.coins('p2wpkh', 2)", True, on=away)
    away.evaluate("() => document.querySelector('.locktime-preset[data-mode=none]').click()")
    create(away)
    test("control: offline build signs native SegWit", made(away) == [2, False, True] and not dialogs, f"{made(away)} {dialogs}")
    away.context.close()

    # ----------------------------------------------------------
    section("Large E. P2PKH inputs carry only their previous transaction")
    # ----------------------------------------------------------
    sweep("['p2pkh', 'p2wpkh', 'p2sh-p2wpkh', 'p2tr'].flatMap(t => T.coins(t, 1, 2))")
    create()
    utxo = page.evaluate("""() => T.created().data.inputs.map(i => [!!i.witnessUtxo, !!i.nonWitnessUtxo])""")
    test("which UTXO fields each type has", utxo == [[False, True], [True, False], [True, True], [True, False]], f"{utxo} {dialogs}")
    # Another wallet signs three; the P2PKH key is on this page and signs at Combine.
    sweep("['p2pkh', 'p2wpkh', 'p2sh-p2wpkh', 'p2tr'].flatMap(t => T.coins(t, 1, 2))")
    page.evaluate("""() => { window._fn.setRowWif(document.querySelector('#utxoContainer [data-utxo]'), COINS[0].kp.toWIF());
      window._fn.updateStepLayout(); }""")
    create()
    page.evaluate("() => { const p = T.created(); [1, 2, 3].forEach(i => T.sign(p, i, COINS[i], i === 3 ? 0 : 1)); T.signCalls = 0; T.upload(p); }")
    page.click("#nextToSign")
    page.click("#combinePsbt")
    page.wait_for_timeout(500)
    test("mixed sweep: the P2PKH key signs at Combine and the transaction is final", made() == [1, False, True] and not dialogs,
         f"{made()} {dialogs}")
    # Read by a page that has no row for the coin: its amount is only in output 2 of that transaction.
    sweep("T.coins('p2pkh', 1, 2)")
    create()
    psbt = page.evaluate("() => document.getElementById('psbtHex').textContent.trim()")
    fee = page.evaluate("() => 100000 - Number(T.created().txOutputs[0].value)")
    page.evaluate("() => { const p = T.created(), k = COINS[0]; T.sign(p, 0, k, 1); window._fn.resetAll(); T.upload(p); }")
    page.click(".step-indicator .step >> nth=1")
    page.click("#combinePsbt")
    page.wait_for_timeout(500)
    test("uploaded elsewhere: total in and fee come from the right output", "Total in: 100,000 sats" in text()
         and f"Fee: {fee:,} sats" in text() and made()[2] is True, f"{fee} {dialogs}")
    decoder = page.context.new_page()
    decoder.goto(f"{base.rsplit('/', 1)[0]}/psbt-decoder/?network=testnet&embed=1#{psbt}")
    decoder.wait_for_timeout(700)
    shown = decoder.inner_text("body")
    test("the preview shows amount and fee, without a complaint about the UTXO data",
         "100,000" in shown and f"{fee} sat" in shown and "witness_utxo provided" not in shown, shown[:600])
    decoder.close()

    # ----------------------------------------------------------
    section("Large F. Nothing larger than nodes relay")
    # ----------------------------------------------------------
    sweep("T.coins('p2wpkh', 1500)", True)
    vsize = page.evaluate("() => window._fn.estimateVsize()")
    line = page.text_content("#feeCalc")
    create()
    said = re.search(r'use "Remove the ([\d,]+) smallest coins"', text())
    n = int(said.group(1).replace(",", "")) if said else 0
    test("1,500 P2WPKH coins: refused before anything is asked or signed", vsize == 102044 and made() == NOTHING and not asked()
         and [t for t, _ in dialogs] == ["alert"] and "102,044 vB" in text() and "100,000 vB" in text() and n > 0, f"{vsize} {dialogs}")
    TOO_LARGE = "\u26a0 Too large to send: about 102,044 vB, the limit is 100,000 vB. Remove some coins."
    block = page.evaluate("""() => { const w = document.querySelector('#feeCalc .too-large'); return w && [w.textContent, getComputedStyle(w).display]; }""")
    test("the fee line says so beforehand, on a line of its own", line.startswith("Estimated fee: ") and "(102,044 vB, " in line
         and line.endswith(TOO_LARGE + "The 31 smallest coins are worth 3,100,000 sats together.") and block == [TOO_LARGE, "block"], f"{line} {block}")
    test("the alert starts with what to do", text() == 'Too large for one transaction. Open "Network fee" and use "Remove the 31 smallest coins", or remove coins yourself, '
         "and sweep those in a second transaction.\n\nThe transaction would be about 102,044 vB. Nodes do not relay more than 100,000 vB.", text())
    shown = page.evaluate("""() => ['feeCalc', 'feeRateSummary'].map(id => { const el = document.getElementById(id),
      warning = el.querySelector('.too-large'), probe = document.body.appendChild(document.createElement('i'));
      probe.style.color = '#ff8a80';
      const red = !!warning && getComputedStyle(warning).color === getComputedStyle(probe).color; probe.remove();
      return [el.textContent, warning && warning.textContent, red]; })""")
    test("collapsed summary: the warning alone is marked, after a space and without a dash",
         shown[1][0].endswith("% \u26a0 too large to send: open\u00a0to\u00a0fix") and "\u2014" not in shown[1][0]
         and shown[1][1] == "\u26a0 too large to send: open\u00a0to\u00a0fix", f"{shown}")
    in_summary = "#feeRateSummary .too-large"
    opened = [page.is_visible("#feeRateBody"), page.is_visible(in_summary), page.is_visible("#feeCalc .too-large")]
    page.click("#feeRateToggle")
    folded = [page.is_visible("#feeRateBody"), page.is_visible(in_summary)]
    page.click("#feeRateToggle")
    test("the warning shows once: in the open section, or in the summary when it is folded", opened == [True, False, True] and folded == [False, True]
         and not page.is_visible(in_summary), f"{opened} {folded}")
    test("line and summary: the warning is in the light red", all(red for _, _, red in shown), f"{shown}")
    test("thousands separators in the collapsed summary", re.match(r"~\d{1,3}(,\d{3})+ sats \u2022 ", shown[1][0]), shown[1][0])
    left = page.evaluate("""(n) => { const F = window._fn, at = () => F.estimateVsize() <= 100000, res = [];
      const drop = k => { [...document.querySelectorAll('#utxoContainer [data-utxo]')].slice(0, k).forEach(r => r.remove()); };
      drop(n - 1); res.push(at()); drop(1); res.push(at()); F.updateOutputPercentages();
      return [...res, F.tooLargeProblem(), /too large/i.test(document.getElementById('feeCalc').textContent)]; }""", max(n, 1))
    test("removing that many is exactly enough", left == [False, True, None, False], f"{n} {left}")
    sweep("[...T.coins('p2wpkh', 300), ...T.coins('p2pkh', 640)]")
    create()
    offered = text().startswith('Too large for one transaction. Open "Network fee" and use "Remove the ')
    # Without a button to offer, the text gives a count that is enough whichever coins are removed.
    text_ = page.evaluate("""() => { const F = window._fn;
      document.querySelectorAll('#utxoContainer [data-utxo]').forEach(r => { r.querySelectorAll('input')[0].value = ''; });
      F.updateOutputPercentages(); return F.tooLargeProblem(); }""")
    said = re.match(r"Remove about ([\d,]+) of the 940 coins, and sweep those in a second transaction\.\n\nThe transaction would be", text_)
    n = int(said.group(1)) if said else 0
    over = page.evaluate("() => window._fn.estimateVsize()") - 100000
    test("mixed types: the count is enough whichever coins are removed", n == -(-over // 68) and offered and made() == NOTHING, f"{over} {n} {dialogs} {text_}")
    sweep("T.coins('p2wpkh', 2)", True)
    page.evaluate("""() => { const row = document.querySelector('#outputContainer [data-output]');
      for (let i = 0; i < 3300; i++) row.parentNode.appendChild(row.cloneNode(true)); }""")
    page.evaluate("() => { const a = document.querySelector('#outputContainer .output-address').value;"
                  " document.querySelectorAll('#outputContainer .output-address').forEach(i => { i.value = a; }); }")
    create()
    test("too many outputs: says that, not to remove coins", text().startswith("Pay some of the outputs") and "outputs alone are too many" in text() and "Remove about" not in text()
         and made() == NOTHING, f"{dialogs}")
    page.evaluate("() => window._fn.updateOutputPercentages()")
    line = page.text_content("#feeCalc")
    test("too many outputs: the fee line says to remove outputs", line.endswith(" vB, the limit is 100,000 vB. Remove some outputs."), line[-120:])

    # ----------------------------------------------------------
    section("Large G. A PSBT too big for a Coldcard is asked about")
    # ----------------------------------------------------------
    FAT = """(() => { const k = T.key('p2pkh'), prev = new window._bitcoin.Transaction(); prev.version = 2;
      prev.addInput(window._Buffer.alloc(32, 5), 0);
      for (let i = 0; i < 2000; i++) prev.addOutput(k.pay.output, 100000n);
      return Array.from({ length: COUNT }, (_, vout) => ({ ...k, prev, txid: prev.getId(), vout })); })()"""
    for ok in (False, True):
        sweep(FAT.replace("COUNT", "35"))
        accept[0] = ok
        create()
        said = [m for t, m in dialogs if t == "confirm"]
        test(f"35 coins of one 68 KB transaction, answer {ok}: one question, {'shown' if ok else 'nothing kept'}",
             len(said) == len(dialogs) == 1 and said[0].startswith("A Coldcard will refuse this file.") and "2.3 MB" in said[0]
             and "at most 2 MB" in said[0] and "Software wallets" in said[0] and said[0].endswith("or go ahead anyway.")
             and made() == (UNSIGNED if ok else NOTHING) and page.is_visible("#psbtResult") is ok, f"{made()} {dialogs}")
    sweep(FAT.replace("COUNT", "30"))
    create()
    test("control: 30 of them fit, no question", made() == UNSIGNED and not dialogs, f"{made()} {dialogs}")
    sweep(FAT.replace("COUNT", "35"), True)
    create()
    test("control: signed on this page, no question", made() == [35, False, True] and not dialogs, f"{made()} {dialogs}")

    # ----------------------------------------------------------
    section("Large H. An address with more coins than the server lists")
    # ----------------------------------------------------------
    keys = page.evaluate("""() => { window._fn.resetAll(); const k = T.key('p2wpkh'), v = window.__vendor;
      const root = v.BIP32Factory(v.ecc).fromSeed(window._Buffer.alloc(32, 3), window._bitcoin.networks.testnet);
      const node = root.derivePath("m/84'/1'/0'");
      return { address: k.address, wif: k.kp.toWIF(), xpub: node.neutered().toBase58(),
               first: window._fn.pubkeyToAddress(window._Buffer.from(node.derive(0).derive(0).publicKey), 'p2wpkh', window._fn.getSelectedNetwork()),
               three: [0, 1, 2].map(i => window._fn.pubkeyToAddress(window._Buffer.from(node.derive(0).derive(i).publicKey), 'p2wpkh', window._fn.getSelectedNetwork())) }; }""")
    many = (400, "Too many unspent transaction outputs (>500). Contact support to raise limits.")
    srv["utxo"] = {keys["address"]: many, keys["first"]: many}
    for what in ("address", "wif", "xpub"):
        page.evaluate("() => window._fn.resetAll()")
        srv["asked"].clear()
        page.fill("#fetchAddress", keys[what])
        page.click("#fetchUtxosBtn")
        if what == "xpub":
            page.click(".hd-type-card >> nth=0")
            page.click("#hdAddrList input >> nth=0")
            page.click("#hdImportGo")
        page.wait_for_timeout(1500)
        status = page.text_content("#hdImportStatus" if what == "xpub" else "#fetchStatus")
        test(f"{what}: says there are more than 500 coins and points at Backend, asked once",
             "more than 500 coins" in status and "own node under Backend" in status and "No coin" not in status
             and page.locator("#utxoContainer [data-utxo]").count() == 0 and len(asked()) == 1
             and "Press Import" not in status, f"{status} {asked()}")
        WHY = "has more than 500 coins, too many for this server to list. To sweep it, use your own node under Backend."
        want = {"address": f"This address {WHY}", "wif": f"This key's Native SegWit address {WHY} Nothing was added.",
                "xpub": f"\u26a0 0/0 {WHY} Nothing was imported."}[what]
        test(f"{what}: says so in plain sentences", status == want, status)
        if what == "xpub":
            page.click("#hdImportCancel")
    # Asking again helps only an address that failed for another reason
    for crowded, says in (((0,), "Press Import to retry 0/1, 0/2. "), ((), "Press Import to retry them. ")):
        page.evaluate("() => window._fn.resetAll()")
        page.fill("#fetchAddress", keys["xpub"])
        page.click("#fetchUtxosBtn")
        page.click(".hd-type-card >> nth=0")
        for i in range(3):
            page.click(f"#hdAddrList input >> nth={i}")
        srv["utxo"] = {a: many if i in crowded else (503, "down") for i, a in enumerate(keys["three"])}
        page.click("#hdImportGo")
        page.wait_for_function("() => /Could not check/.test(document.getElementById('hdImportStatus').textContent)", timeout=10000)
        status = page.text_content("#hdImportStatus")
        test(f"three addresses fail, {len(crowded)} with too many coins: only the others are to be retried",
             status.count("These may hold funds. " + says) == 1 and status.count("Press Import") == 1
             and all((f"\u26a0 0/{i} has more than 500 coins" if i in crowded else f"0/{i} (") in status for i in range(3)), status)
        page.click("#hdImportCancel")
    page.fill("#fetchAddress", keys["xpub"])
    page.click("#fetchUtxosBtn")
    page.click(".hd-type-card >> nth=0")
    for i in range(2):
        page.click(f"#hdAddrList input >> nth={i}")
    srv["utxo"] = {a: many for a in keys["three"]}
    page.click("#hdImportGo")
    page.wait_for_function("() => /Nothing was imported/.test(document.getElementById('hdImportStatus').textContent)", timeout=10000)
    status = page.text_content("#hdImportStatus")
    test("two addresses with too many coins: one sentence for both, nothing to retry", status == "\u26a0 0/0, 0/1 have more than 500 coins, "
         "too many for this server to list. To sweep them, use your own node under Backend. Nothing was imported.", status)
    page.click("#hdImportCancel")
    srv["utxo"] = {}

    # ----------------------------------------------------------
    section("Large I. Amounts of several P2WPKH coins signed here are compared")
    # ----------------------------------------------------------
    COSTLY = "If an amount is wrong, the miner fee could be much higher than shown.\n\n"
    LIE = """(() => { const c = T.coins('p2wpkh', 2); const p = c[1].prev; p.outs[0].value = 900000n;
      c[1].txid = p.getId(); return c; })()"""
    ids = sweep("T.coins('p2wpkh', 2)", True)
    create()
    test("two looked-up P2WPKH coins with keys: both transactions asked for, then signed",
         sorted(asked()) == sorted(ids) and made() == [2, False, True] and not dialogs, f"{asked()} {made()} {dialogs}")
    sweep(LIE, True)
    create()
    test("the server lied about one amount: refused, nothing signed", made() == NOTHING and "Input #2" in text()
         and "900,000 sats" in text() and "Nothing was signed" in text(), f"{made()} {dialogs}")
    for ok in (False, True):
        sweep("[...T.coins('p2wpkh', 1), ...T.coins('p2sh-p2wpkh', 1)]", True)
        srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
        accept[0] = ok
        create()
        test(f"mempool.space does not return them, answer {ok}: asked once, {'signed' if ok else 'nothing signed'}",
             dialogs == [("confirm", "The amounts of these coins could not be double-checked, because mempool.space did not send "
                         "their transactions: Input #1, Input #2.\n\n" + COSTLY + "Go back and try again in a moment (safer), or go ahead anyway.")]
             and made() == ([2, False, True] if ok else NOTHING), f"{made()} {dialogs}")
    for where in ("custom backend", "server.py"):
        page.evaluate("() => window._fn.resetAll()")
        if where == "server.py":
            page.select_option("#network", "regtest")  # serverMode stands for the selected network
        page.evaluate("""(own) => { const F = window._fn;
          if (own) F.setBackendOverride('testnet', 'http://127.0.0.1:9/api'); else F.serverMode = true; }""", where == "custom backend")
        sweep("T.coins('p2wpkh', 2)", True)
        srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
        create()
        first = [len(asked()), made(), list(dialogs)]
        sweep(LIE, True)
        create()
        test(f"{where}: no question when they are missing, still refused when they contradict",
             first == [2, [2, False, True], []] and made() == NOTHING and "900,000 sats" in text(), f"{first} {made()} {dialogs}")
        page.evaluate("() => { const F = window._fn; F.resetAll(); F.setBackendOverride('testnet', null); F.serverMode = false; }")
    page.select_option("#network", "testnet")
    page.wait_for_timeout(200)
    MANY = ("were not double-checked, because this sweep has too many coins to check (they come from more than 50 transactions): ", "Go back and sweep fewer coins "
            "at a time, so that Dustpan can check them (safer), or go ahead anyway.")
    for count, want, ok in ((50, 50, True), (51, 0, False), (51, 0, True)):
        sweep(f"T.coins('p2wpkh', {count})", True)
        accept[0] = ok
        create()
        test(f"{count} such coins: {want} lookups, {'asked once why' if count > 50 else 'not asked'}, answer {ok}",
             len(asked()) == want and made() == ([count, False, True] if ok else NOTHING)
             and dialogs == ([("confirm", "The amounts of these coins " + MANY[0] + "Input #1, Input #2, Input #3 and 48 more.\n\n"
                               + COSTLY + MANY[1])] if count > 50 else []), f"{len(asked())} {made()} {dialogs}")
    for own in (False, True):
        page.evaluate("(own) => window._fn.setBackendOverride('testnet', own ? 'http://127.0.0.1:9/api' : null)", own)
        sweep(f"T.coins('{'p2wpkh' if own else 'p2tr'}', 51)", True)
        create()
        test(f"51 {'on your own node' if own else 'Taproot coins'}: not asked", made() == [51, False, True] and not dialogs, f"{made()} {dialogs}")
    page.evaluate("() => window._fn.setBackendOverride('testnet', null)")
    sweep("T.coins('p2sh-p2wpkh', 51)", True)
    create()
    test("51 nested SegWit coins: all looked up, so not asked", len(asked()) == 51 and made() == [51, False, True] and not dialogs, f"{len(asked())} {dialogs}")
    gone = sweep("T.coins('p2sh-p2wpkh', 51)", True)[7]
    srv["tx"] = lambda txid, n: (404, {}, "") if txid == gone else (200, {}, srv["txs"][txid])
    create()
    test("one of them missing: the reason is the server, in the singular", len(dialogs) == 1 and text().startswith(
         "The amount of this coin could not be double-checked, because mempool.space did not send its transaction: Input #8."), f"{dialogs}")
    gone = sweep("[...T.coins('p2wpkh', 51), ...T.coins('p2sh-p2wpkh', 1)]", True)[51]
    srv["tx"] = lambda txid, n: (404, {}, "")
    create()
    test("51 P2WPKH coins not looked up and a nested one that failed: listed apart, each with its reason and remedy", asked() == [gone]
         and len(dialogs) == 1 and text() == "The amounts of these coins " + MANY[0] + "Input #1, Input #2, Input #3 and 48 more.\n\n"
         "The amount of this coin could not be double-checked, because mempool.space did not send its transaction: Input #52.\n\n" + COSTLY
         + "Go back and sweep fewer coins at a time, so that Dustpan can check them, and try the others again in a moment (safer), "
         "or go ahead anyway.", f"{len(asked())} {dialogs}")
    sweep("[...T.coins('p2wpkh', 2), ...T.coins('p2pkh', 1)]")
    page.evaluate("() => [...document.querySelectorAll('#utxoContainer [data-utxo]')].slice(0, 2).forEach((r, i) => window._fn.setRowWif(r, COINS[i].kp.toWIF()))")
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    create()
    test("such coins and a legacy coin for Bitcoin Core: one question for all of them", made() == UNSIGNED and len(dialogs) == 1
         and all(x in text() for x in ("1 legacy coin (", "Input #3.", "Input #1, Input #2.")) and text().count(COSTLY) == 1, f"{made()} {dialogs}")
    sweep("T.coins('p2wpkh', 2)")
    page.evaluate("""() => { window._fn.setRowWif(document.querySelector('#utxoContainer [data-utxo]'), COINS[0].kp.toWIF()); }""")
    create()
    test("only one of them signed here: no lookup", not asked() and made() == UNSIGNED and not dialogs, f"{asked()} {dialogs}")

    sweep("T.coins('p2pkh', 1)", True)
    srv["tx"] = lambda txid, n: (500, {}, "down") if n < 4 else None
    page.click("#createPsbt")
    page.wait_for_timeout(500)
    label = page.text_content("#createPsbt")
    ready = len(srv["held"]) == 1
    for txid, rt in srv["held"]:
        rt.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body=srv["txs"][txid])
    page.wait_for_timeout(500)
    test("three lookups failed: the button says so, then goes on", ready and label == "mempool.space: no answer, retrying\u2026"
         and page.text_content("#createPsbt") == "Sign and review (nothing is sent yet)" and made()[2] is True, f"{label} {dialogs}")
    page.evaluate("() => window._fn.setBackendOverride('testnet', 'http://127.0.0.1:9/api')")
    sweep("T.coins('p2pkh', 1)", True)
    srv["tx"] = lambda txid, n: (500, {}, "down") if n < 4 else None
    page.click("#createPsbt")
    page.wait_for_timeout(500)
    label = page.text_content("#createPsbt")
    ready = len(srv["held"]) == 1
    for txid, rt in srv["held"]:
        rt.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body=srv["txs"][txid])
    page.wait_for_timeout(500)
    test("the same with your own node", ready and label == "Your node: no answer, retrying\u2026" and made()[2] is True,
         f"{label} {dialogs}")
    page.evaluate("() => window._fn.setBackendOverride('testnet', null)")

    # ----------------------------------------------------------
    section("Large J. A legacy coin without its transaction, for Bitcoin Core only")
    # ----------------------------------------------------------
    for offline in (False, True):
        p = open_page(offline=True) if offline else page
        for ok in (False, True):
            sweep("[...T.coins('p2wpkh', 1), ...T.coins('p2pkh', 1)]", on=p)
            srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
            if offline:
                p.evaluate("() => document.querySelector('.locktime-preset[data-mode=none]').click()")
            accept[0] = ok
            create(p)
            left = p.evaluate("""() => window._fn.lastPsbt && T.created().data.inputs.map(i => [!!i.witnessUtxo, !!i.nonWitnessUtxo])""")
            test(f"software signer, no key (offline: {offline}), answer {ok}: asked, {'built' if ok else 'nothing built'}",
                 [t for t, _ in dialogs] == ["confirm"] and text() ==
                 "1 legacy coin (its address starts with m or n) would go into the PSBT without its previous transaction, which "
                 + ("this offline build cannot look up" if offline else "could not be fetched") + ": Input #2.\n\nBitcoin Core can still sign this file, "
                 "because it looks the transactions up itself. A hardware wallet or Sparrow will refuse it.\n\nThe amount of this coin could not be "
                 "checked.\n\n" + COSTLY + "Go back and " + ("create the transaction to sign with the online page" if offline else "try again in a moment")
                 + " (safer), or go ahead anyway."
                 and left == ([[True, False], [False, False]] if ok else None), f"{left} {dialogs}")
        if offline:
            p.context.close()
    claim = page.evaluate("""() => { const F = window._fn, B = window._Buffer, k = T.key('p2pkh'), other = T.key('p2wpkh');
      const psbt = T.sign(T.psbt(k), 0, k, 1); psbt.finalizeAllInputs();
      const right = F.checkPsbtFinalizedInputs(psbt);
      psbt.data.inputs[0].nonWitnessUtxo = other.prev.toBuffer();  // not the transaction this input spends
      const wrong = F.checkPsbtFinalizedInputs(psbt);
      const w = T.psbt(other); w.data.inputs[0].finalScriptSig = B.from('00', 'hex');
      const bug = F.checkPsbtFinalizedInputs(w);
      delete w.data.inputs[0].witnessUtxo; w.data.inputs[0].nonWitnessUtxo = other.prev.toBuffer();
      return [right, wrong, bug, F.checkPsbtFinalizedInputs(w)]; }""")
    test("the scriptSig check reads a previous transaction only when it is the right one",
         claim[:2] == [None, None] and all(c and "Input #1" in c for c in claim[2:]), f"{claim}")

    # ----------------------------------------------------------
    section("Large K. The Broadcast card shows one transaction, the right one")
    # ----------------------------------------------------------
    def card():
        """The Broadcast card as the user sees it."""
        return page.evaluate("""() => { const see = id => document.getElementById(id).offsetParent !== null;
          const say = id => see(id) ? document.getElementById(id).innerText.trim() : '';
          return { combine: see('combineSection'), broadcast: see('broadcastSection'), done: say('combinedDone'),
                   preview: see('finalTxPreview'), result: say('broadcastResult') }; }""")

    def keys_held():
        return page.evaluate("() => [...document.querySelectorAll('#utxoContainer [data-utxo]')].map(r => !!window._fn.getRowWif(r))")

    def tx():
        return page.evaluate("() => window._fn.finalTxHex")

    def click(sel):
        dialogs.clear()
        page.click(sel)
        page.wait_for_timeout(400)

    def combine_signed(coins_js, keep=()):
        """Create a PSBT, sign it elsewhere, combine it; coins in `keep` have their key here."""
        sweep(coins_js)
        page.evaluate("""(keep) => { keep.forEach(i => window._fn.setRowWif(document.querySelectorAll('#utxoContainer [data-utxo]')[i], COINS[i].kp.toWIF()));
          window._fn.updateStepLayout(); }""", list(keep))
        create()
        page.evaluate("(keep) => { const p = T.created(); COINS.forEach((k, i) => keep.includes(i) || T.sign(p, i, k, 1)); T.upload(p); }", list(keep))
        page.click("#nextToSign")
        click("#combinePsbt")
        return tx()

    def type_key(js):
        page.evaluate("""(wif) => { const f = document.querySelector('#utxoContainer .wif-key'); f.value = wif;
          f.dispatchEvent(new Event('input', { bubbles: true })); }""", page.evaluate(js))

    sweep("T.coins('p2wpkh', 2)", True)
    create()
    click("#broadcastTx")
    sent = card()
    click("#backToCreate")
    label = page.text_content("#createPsbt")
    create()
    click("#nextToSign")
    now = card()
    test("one-click send: its TXID is shown, then the button says Create transaction to sign", sent["result"].startswith("Broadcasted TXID:")
         and label == "Create transaction to sign", f"{sent} {label}")
    test("a PSBT after it: the Broadcast card takes signed files and shows nothing old",
         now == {"combine": True, "broadcast": False, "done": "", "preview": False, "result": ""} and page.is_visible("#combinePsbt"), f"{now}")

    ready = combine_signed("T.coins('p2wpkh', 1)")
    said = card()["done"]
    click("#backToCreate")
    type_key("() => COINS[0].kp.toWIF()")
    page.fill("#feeRate", "3")
    create()
    old = page.text_content("#combinedResult")
    test("one-click after a combined transaction: the combined one is gone", bool(ready) and said.startswith("Signatures combined")
         and tx() not in (None, ready) and old == "", f"{said} {old[:40]}")

    ready = combine_signed("T.coins('p2wpkh', 1)")
    click("#backToCreate")
    type_key("() => T.key('p2wpkh').kp.toWIF()")
    create()
    failed = "Could not sign" in text()
    page.evaluate("() => document.querySelector('#utxoContainer .wif-clear').click()")
    click(".step-indicator .step >> nth=1")
    test("a Create that fails after it: transaction and card both go", bool(ready) and failed and tx() is None
         and page.text_content("#combinedDone") == "" and page.text_content("#combinedResult") == ""
         and not page.is_visible("#finalTxPreview"), f"{failed} {card()}")
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    click("#broadcastTx")
    mine = tx()
    click("#backToCreate")
    type_key("() => T.key('p2wpkh').kp.toWIF()")
    create()
    failed = "Could not sign" in text()
    click(".step-indicator .step >> nth=1")
    test("the same after it was sent: its TXID stays", failed and tx() == mine and card()["result"].startswith("Broadcasted TXID:"), f"{card()}")

    def answer_post(status=200, body=None):
        dialogs.clear()
        hex_sent, rt = srv["posts"].pop(0)
        rt.fulfill(status=status, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=body or txid_of(hex_sent))
        page.wait_for_timeout(500)
        return txid_of(hex_sent)

    for status, body, says in ((200, None, "was broadcast."), (400, "min relay fee not met", "REJECTED"), (200, "queued", "unknown")):
        # One click, and another one while the first is still being sent
        srv["posts"].clear()
        srv["hold_post"] = True
        sweep("T.coins('p2wpkh', 1)", True)
        create()
        click("#broadcastTx")
        click("#backToCreate")
        page.fill("#feeRate", "5")
        create()
        newer = tx()
        txid = answer_post(status, body)
        test(f"new one-click transaction during the send ({says}): it keeps keys, intent and card; the outcome is told",
             newer and tx() == newer and keys_held() == [True] and page.evaluate("() => !!window._fn.intentSnapshot")
             and card()["result"] == "" and [t for t, _ in dialogs] == ["alert"] and txid in text() and says in text()
             and txid != txid_of(newer), f"{keys_held()} {card()} {dialogs}")
        # A PSBT with one key here: the sent transaction is still on the card
        srv["posts"].clear()
        first = combine_signed("T.coins('p2wpkh', 2)", keep=[1])
        click("#broadcastTx")
        click("#backToCreate")
        page.fill("#feeRate", "5")
        create()
        built = page.evaluate("() => window._fn.lastPsbt.toHex()")
        txid = answer_post(status, body)
        same = page.evaluate("""(h) => { const F = window._fn; return F.lastPsbt.toHex() === h && !!F.intentSnapshot
          && F.assertMatchesIntent(h).ok && F.formChangedSinceCreate() === false; }""", built)
        test(f"new PSBT during the send ({says}): keys and intent stay, the sent one is not shown as unsent",
             bool(first) and same and keys_held() == [False, True] and txid in text() and says in text()
             and tx() == (None if says == "was broadcast." else first), f"{same} {keys_held()} {dialogs}")
    # The answer comes while the next Create still looks coins up: nothing new is on the page yet
    srv["posts"].clear()
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    click("#broadcastTx")
    click("#backToCreate")
    extra = page.evaluate("() => { const k = T.coins('p2pkh', 1)[0]; T.addCoin(k, true); return [k.txid, k.prev.toHex()]; }")
    srv["txs"][extra[0]] = extra[1]
    srv["tx"] = lambda txid, n: None
    srv["held"].clear()
    page.click("#createPsbt")
    page.wait_for_timeout(300)
    ready = bool(srv["held"]) and page.text_content("#createPsbt").startswith("Checking coins")
    txid = answer_post()
    test("answer while a Create is still running: told in an alert, no key and no intent is dropped",
         ready and keys_held() == [True, True] and page.evaluate("() => !!window._fn.intentSnapshot") and card()["result"] == ""
         and dialogs == [("alert", f"TXID:\n{txid}\n\nThe transaction you sent earlier was broadcast.")], f"{ready} {keys_held()} {card()} {dialogs}")
    dialogs.clear()
    srv["tx"] = lambda txid, n: (200, {}, srv["txs"][txid])
    for t, rt in srv["held"]:
        rt.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body=srv["txs"][t])
    page.wait_for_timeout(500)
    test("and that Create goes on to sign both coins", tx() is not None and txid_of(tx()) != txid and not dialogs, f"{dialogs}")
    shown = card()
    srv["posts"].clear()
    srv["hold_post"] = False
    if shown["broadcast"]:
        click("#broadcastTx")
    test("its Broadcast button is there and sends it", shown["broadcast"] and not shown["combine"]
         and [h for h, _ in srv["posts"]] == [tx()] and card()["result"].startswith("Broadcasted TXID:"), f"{shown} {len(srv['posts'])} {dialogs}")
    srv["hold_post"] = True

    srv["posts"].clear()
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    click("#broadcastTx")
    page.evaluate("() => T.addCoin(T.coins('p2wpkh', 1)[0], true)")
    txid = answer_post()
    test("a coin added during the send keeps its key, the sent one loses it", keys_held() == [False, True]
         and txid in card()["result"] and not dialogs, f"{keys_held()} {card()} {dialogs}")
    srv["hold_post"] = False

    # ----------------------------------------------------------
    section("Large L. A reset leaves no transaction and no camera behind")
    # ----------------------------------------------------------
    HOLDERS = """() => { const at = [];
      document.querySelectorAll('body *:not(script)').forEach(e => {
        const own = [...e.childNodes].filter(n => n.nodeType === 3).map(n => n.data).join('') + (e.value || '') + (e.src || '') + (e.href || '');
        if (/[0-9a-f]{120}/i.test(own)) at.push(e.id || e.className || e.tagName);
        if (e.tagName === 'CANVAS' && e.width && e.height && !/^(300x150)$/.test(e.width + 'x' + e.height)) at.push(e.id);
      });
      if (window._qrInterval || window._finalQrInterval) at.push('interval');
      return at; }"""
    combine_signed("T.coins('p2wpkh', 12)")
    page.evaluate("() => { document.getElementById('showFinalTxQr').click(); document.getElementById('psbtResult').style.display = ''; document.getElementById('showQrPsbt').click(); }")
    before = page.evaluate(HOLDERS)
    click(".step-indicator .step >> nth=0")
    test("after a combined sweep with both QR codes open", {"psbtHex", "combinedResult", "psbtQrCanvas", "finalTxQrCanvas"} <= set(before)
         and page.evaluate(HOLDERS) == [] and page.evaluate("() => document.getElementById('finalTxQrDisplay').style.display") == "none",
         f"{before} {page.evaluate(HOLDERS)}")
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    before = page.evaluate(HOLDERS)
    click(".step-indicator .step >> nth=0")
    test("after a one-click sweep", "wifSignedTxHex" in before and page.evaluate(HOLDERS) == [], f"{before} {page.evaluate(HOLDERS)}")

    page.evaluate("""() => { window.CAMS = []; window.PERMIT = null;
      navigator.mediaDevices.getUserMedia = async () => {
        if (window.PERMIT !== null) await new Promise(ok => { window.PERMIT = ok; });
        const c = document.createElement('canvas'); c.width = c.height = 64;
        const draw = () => { c.getContext('2d').fillRect(0, 0, 64, 64); requestAnimationFrame(draw); }; draw();
        const s = c.captureStream(); CAMS.push(s.getTracks()[0]); return s; }; }""")
    live = "() => CAMS.map(t => t.readyState)"
    net = 0
    for button, area in (("#fetchScanQrBtn", "#fetchScannerArea"), ("#scanQrBtn", "#qrScannerArea")):
        for leave in ("reset", "network"):
            for pending in (False, True):
                page.evaluate("(p) => { CAMS.length = 0; window.PERMIT = p ? 1 : null; }", pending)
                if button == "#scanQrBtn":
                    click(".step-indicator .step >> nth=1")
                click(button)
                ready = page.evaluate(live) == ([] if pending else ["live"]) and page.is_visible(area) is not pending
                if leave == "reset":
                    click(".step-indicator .step >> nth=0")
                else:
                    net += 1
                    page.select_option("#network", "mainnet" if net % 2 else "testnet")
                if pending:
                    page.evaluate("() => window.PERMIT()")
                page.wait_for_timeout(300)
                said = [m for t, m in dialogs if t == "alert"]
                area_shown = page.evaluate("(a) => document.querySelector(a).style.display !== 'none'", area)
                test(f"{button}, {leave}, permission {'pending' if pending else 'given'}: the camera is released",
                     ready and page.evaluate(live) == ["ended"] and not area_shown and not said, f"{ready} {page.evaluate(live)} {area_shown} {said}")
                page.evaluate("() => { window._fn.stopQrScanner(); window._fn.stopFetchQrScanner(); window._fn.resetAll(); }")
    page.select_option("#network", "testnet")

    # ----------------------------------------------------------
    section("Large M. A late answer from a backend the user has left")
    # ----------------------------------------------------------
    def saved():
        return page.evaluate("() => ['mainnet', 'testnet'].map(n => window._fn.getBackendOverride(n))")
    srv["hold_tip"] = True
    for how in ("network switch", "network and back", "Reset button"):
        srv["held_tip"].clear()
        page.fill("#backendUrl", "http://127.0.0.1:9/api")
        page.click("#backendApply")
        page.wait_for_timeout(200)
        ready = len(srv["held_tip"]) == 1 and page.text_content("#backendStatus") == "Checking backend..."
        if how == "Reset button":
            page.click("#backendResetBtn")
        else:
            page.select_option("#network", "mainnet")
            if how == "network and back":
                page.select_option("#network", "testnet")
        for rt in srv["held_tip"]:
            rt.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body="900000")
        page.wait_for_timeout(300)
        test(f"{how}: nothing saved, nothing said", ready and saved() == [None, None] and "Connected" not in page.text_content("#backendStatus")
             and page.input_value("#backendUrl") == "", f"{ready} {saved()} {page.text_content('#backendStatus')}")
        page.evaluate("() => ['mainnet', 'testnet'].forEach(n => window._fn.setBackendOverride(n, null))")
        page.select_option("#network", "testnet")
    srv["held_tip"].clear()
    page.fill("#backendUrl", "http://127.0.0.1:9/api")
    page.click("#backendApply")
    page.wait_for_timeout(200)
    srv["held_tip"][0].fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body="900000")
    page.wait_for_timeout(300)
    test("control: an answer in time is saved", saved() == [None, "http://127.0.0.1:9/api"]
         and "Connected" in page.text_content("#backendStatus"), f"{saved()}")
    page.evaluate("() => window._fn.setBackendOverride('testnet', null)")
    srv["hold_tip"] = False

    # ----------------------------------------------------------
    section("Large N. 500 rows are added quickly, with the same numbers")
    # ----------------------------------------------------------
    for button, size in (("#addOutputButton", 31), ("#addInputButton", 68)):
        sweep("T.coins('p2wpkh', 1)")
        took, vsize, wipe = page.evaluate("""(sel) => { const b = document.querySelector(sel), t = performance.now();
          for (let i = 0; i < 500; i++) b.click();
          return [performance.now() - t, window._fn.estimateVsize(), +document.querySelector('.output-value').value]; }""", button)
        want = -(-(10.5 + 2 + 68 + 31 + 500 * size) // 1)
        test(f"500 clicks on {button}: under 3 s", took < 3000, f"{took:.0f} ms")
        # Empty input rows change the Wipe amount only at Create or the next edit.
        test(f"{button}: size (and, for outputs, the Wipe amount) counts every row", vsize == want
             and (button == "#addInputButton" or wipe == 100000 - want), f"{vsize} {want} {wipe}")
    sizes = page.evaluate("""() => { const F = window._fn, box = () => document.querySelector('.output-address'), out = [];
      F.resetAll(); const taproot = T.key('p2tr').address;
      for (const a of ['', taproot, 'nonsense', taproot]) { box().value = a; out.push(F.estimateVsize()); }
      document.getElementById('network').value = 'mainnet'; out.push(F.estimateVsize());
      document.getElementById('network').value = 'testnet'; out.push(F.estimateVsize()); return out; }""")
    test("an address counts by its type, on its own network only", sizes == [42, 54, 42, 54, 42, 54], f"{sizes}")

    # ----------------------------------------------------------
    section("Large O. The button says it is signing before the page freezes")
    # ----------------------------------------------------------
    page.evaluate("""() => {
      T.stopCounting();
      const raf = window.requestAnimationFrame, later = window.setTimeout, sign = window._bitcoin.Psbt.prototype.signInput;
      const held = [];
      // Paint waits stay open until releasePaint(). 200 is the limit in afterPaint().
      T.holdPaint = () => { const asked = () => document.getElementById('pageDialog').open;  // a dialog is painted all the same
        window.requestAnimationFrame = f => asked() ? raf.call(window, f) : (held.push(f), 0);
        window.setTimeout = (f, ms, ...a) => ms === 200 && !asked() ? (held.push(f), 0) : later.call(window, f, ms, ...a); };
      T.releasePaint = () => { window.requestAnimationFrame = raf; window.setTimeout = later; held.splice(0).forEach(f => f()); };
      T.noFrames = () => { window.requestAnimationFrame = () => 0; };
      // What the button had shown, and whether a frame came, when the first key was used.
      T.watchFirst = (sel) => { const b = document.querySelector(sel); let frame = false; T.first = null; T.signCalls = 0;
        const seen = new MutationObserver(() => raf.call(window, () => { frame = true; }));
        seen.observe(b, { childList: true, characterData: true, subtree: true });
        T.firstNote = null;
        window._bitcoin.Psbt.prototype.signInput = function (...a) {
          if (!T.signCalls++) { T.first = [b.textContent, b.disabled, frame]; seen.disconnect();
            const note = b.nextElementSibling.firstElementChild;
            T.firstNote = [note.textContent, note.offsetHeight > 0, frame];
            T.firstCovered = getComputedStyle(document.getElementById('backToCreate')).visibility; }
          return sign.apply(this, a); }; };
    }""")
    CREATE, COMBINE, ONE_CLICK = "#createPsbt", "#combinePsbt", "Sign and review (nothing is sent yet)"

    def button(sel):
        return [page.text_content(sel), page.is_disabled(sel)]

    def start(sel, hold=True):
        """Click; with hold the paint wait stays open until release()."""
        dialogs.clear()
        page.evaluate("(hold) => { T.countSigning(); if (hold) T.holdPaint(); }", hold)
        page.click(sel)
        page.wait_for_timeout(250)

    def release(sel):
        page.evaluate("() => T.releasePaint()")
        settle(sel)

    def settle(sel):
        for _ in range(100):
            page.wait_for_timeout(100)
            if page.is_enabled(sel):
                break
        page.wait_for_timeout(150)

    def signed():
        return page.evaluate("() => T.signCalls")

    sweep("T.coins('p2tr', 51)", True)
    page.evaluate("(sel) => T.watchFirst(sel)", CREATE)
    page.click(CREATE)
    settle(CREATE)
    first = page.evaluate("() => T.first")
    test("Create, 51 keys: said, and painted, before the first signature",
         first == ["Signing 51 coins…", True, True] and made() == [51, False, True] and not dialogs, f"{first} {made()} {dialogs}")
    test("Create: the button is back after it", button(CREATE) == [ONE_CLICK, False], f"{button(CREATE)}")

    sweep("T.coins('p2tr', 51)", True)
    start(CREATE)
    waiting = [button(CREATE), made(), list(dialogs)]
    page.evaluate("() => { document.getElementById('createPsbt').onclick(); document.getElementById('feeRate').value = '3'; }")
    page.wait_for_timeout(100)
    release(CREATE)
    paid = page.evaluate("""() => [5100000 - Number(window._fn.lastPsbt.txOutputs[0].value), Math.ceil(window._fn.estimateVsize() * 3),
      window._fn.formChangedSinceCreate()]""")
    test("Create, clicked twice in the wait: each coin is signed once", waiting == [["Signing 51 coins…", True], NOTHING, []]
         and made() == [51, False, True] and not dialogs, f"{waiting} {made()} {dialogs}")
    test("Create reads the form after the wait: the fee typed meanwhile is the one paid", abs(paid[0] - paid[1]) <= 1 and paid[2] is False, f"{paid}")

    sweep("T.coins('p2tr', 51)", True)
    start(CREATE)
    waiting = button(CREATE)
    page.evaluate("() => window._fn.resetAll()")
    now = button(CREATE)
    release(CREATE)
    test("Create, reset in the wait: button free at once, nothing made or said", waiting[1] and now == ["Create transaction to sign", False]
         and made() == NOTHING and not dialogs and button(CREATE) == now, f"{waiting} {now} {made()} {dialogs}")

    sweep("T.coins('p2tr', 51)", True)
    page.fill("#feeRate", "1200")
    accept[0] = False
    start(CREATE)
    waiting = [button(CREATE)[1], list(dialogs)]
    release(CREATE)
    test("Create, question refused: asked only after the wait, nothing signed, button back", waiting == [True, []]
         and [t for t, _ in dialogs] == ["confirm"] and made() == NOTHING and button(CREATE) == [ONE_CLICK, False], f"{waiting} {made()} {dialogs}")
    sweep("T.coins('p2tr', 51)", True)
    type_key("() => T.key('p2wpkh').kp.toWIF()")
    start(CREATE)
    waiting = button(CREATE)[1]
    release(CREATE)
    test("Create, a key that does not fit: the error is told, button back", waiting and "Could not sign" in text()
         and made()[1:] == [False, False] and button(CREATE) == [ONE_CLICK, False], f"{made()} {dialogs} {button(CREATE)}")

    sweep("T.coins('p2wpkh', 51)")
    start(CREATE)
    waiting = button(CREATE)
    release(CREATE)
    test("Create for a PSBT only: Creating…", waiting == ["Creating…", True] and made() == UNSIGNED
         and button(CREATE) == ["Create transaction to sign", False], f"{waiting} {made()} {dialogs}")
    sweep("T.coins('p2wpkh', 50)", True)
    start(CREATE)
    settle(CREATE)
    test("control: 50 coins do not wait", made() == [50, False, True] and not dialogs, f"{made()} {dialogs}")
    page.evaluate("() => T.releasePaint()")
    for how in ("no frames", "hidden tab"):
        sweep("T.coins('p2wpkh', 51)")
        if how == "no frames":
            page.evaluate("() => T.noFrames()")
        else:
            page.evaluate("() => Object.defineProperty(document, 'hidden', { value: true, configurable: true })")
        start(CREATE, hold=how == "hidden tab")
        page.wait_for_timeout(1500)
        test(f"control: {how}: Create goes on all the same", made() == UNSIGNED and button(CREATE) == ["Create transaction to sign", False], f"{made()} {dialogs}")
        page.evaluate("() => { delete document.hidden; T.releasePaint(); }")

    def to_combine(count=51, keys=True):
        """A PSBT with the first coin signed elsewhere, uploaded; the other keys are here."""
        sweep(f"T.coins('p2wpkh', {count})")
        if keys:
            page.evaluate("""() => { document.querySelectorAll('#utxoContainer [data-utxo]').forEach((r, i) => i && window._fn.setRowWif(r, COINS[i].kp.toWIF()));
              window._fn.updateStepLayout(); }""")
        create()
        page.evaluate("""(keys) => { const p = T.created(); COINS.forEach((k, i) => keys && i || T.sign(p, i, k, 1));
          T.upload(p); T.again = () => T.upload(p); }""", keys)
        page.click("#nextToSign")

    IDLE = ["Combine signatures and review", False]
    to_combine()
    page.evaluate("(sel) => T.watchFirst(sel)", COMBINE)
    page.click(COMBINE)
    settle(COMBINE)
    first = page.evaluate("() => T.first")
    test("Combine, 50 keys here: said, and painted, before the first signature",
         first == ["Signing 50 coins…", True, True] and made() == [50, False, True] and not dialogs, f"{first} {made()} {dialogs}")
    test("Combine: the button is back after it", button(COMBINE) == IDLE, f"{button(COMBINE)}")
    # The same file once more while the finished transaction is being sent
    srv["posts"].clear()
    srv["hold_post"] = True
    sent = tx()
    click("#broadcastTx")
    page.evaluate("() => T.again()")
    start(COMBINE)
    waiting = button(COMBINE)
    txid = answer_post()
    kept = [sum(keys_held()), page.evaluate("() => !!window._fn.intentSnapshot"), [t for t, _ in dialogs], txid in text()]
    dialogs.clear()
    release(COMBINE)
    test("Combine, an earlier broadcast answered in the wait: keys and intent stay, Combine finishes", waiting[1]
         and kept == [50, True, ["alert"], True] and signed() == 50 and tx() == sent and not dialogs, f"{waiting} {kept} {signed()} {dialogs}")
    srv["hold_post"] = False

    to_combine()
    start(COMBINE)
    waiting = [button(COMBINE), signed(), list(dialogs)]
    page.evaluate("() => { document.getElementById('combinePsbt').onclick(); document.getElementById('feeRate').value = '3'; window._fn.updateOutputPercentages(); }")
    page.wait_for_timeout(100)
    accept[0] = False
    release(COMBINE)
    test("Combine, clicked twice and the form edited in the wait: asked once, after it; refused, no key is used",
         waiting == [["Signing 50 coins…", True], 0, []] and [t for t, _ in dialogs] == ["confirm"]
         and signed() == 0 and tx() is None and button(COMBINE) == IDLE, f"{waiting} {signed()} {dialogs} {button(COMBINE)}")
    accept[0] = True
    start(COMBINE)
    waiting = button(COMBINE)[1]
    page.click("#psbtList button")
    release(COMBINE)
    test("Combine, the file removed in the wait: an error, no key is used, button back", waiting and "Add a signed file or scan a QR code first." in text()
         and signed() == 0 and tx() is None and button(COMBINE) == IDLE, f"{waiting} {signed()} {dialogs}")
    page.evaluate("() => T.again()")
    start(COMBINE)
    waiting = button(COMBINE)[1]
    click(".step-indicator .step >> nth=0")
    now = button(COMBINE)
    dialogs.clear()
    release(COMBINE)
    test("Combine, reset in the wait: button free at once, nothing signed or said", waiting and now == IDLE and button(COMBINE) == IDLE
         and signed() == 0 and tx() is None and not dialogs, f"{waiting} {now} {signed()} {dialogs}")
    for count, keys in ((3, True), (50, False)):
        to_combine(count, keys)
        start(COMBINE)
        test(f"control: Combine of {count} coins, keys here: {keys}: does not wait", tx() is not None and button(COMBINE) == IDLE and not dialogs,
             f"{dialogs}")
        page.evaluate("() => T.releasePaint()")
    to_combine(51, False)
    start(COMBINE)
    waiting = [button(COMBINE), tx()]
    release(COMBINE)
    test("Combine, 51 signatures and no key here: Checking…, then finished", waiting == [["Checking 51 signatures…", True], None]
         and tx() is not None and signed() == 0 and not dialogs and button(COMBINE) == IDLE, f"{waiting} {dialogs} {button(COMBINE)}")
    for what in ("removed", "replaced"):
        to_combine(51, False)
        start(COMBINE)
        waiting = button(COMBINE)[1]
        page.click("#psbtList button")
        if what == "replaced":
            page.evaluate("() => { const p = T.created(); COINS.forEach((k, i) => T.sign(p, i, k, i === 7 ? 0x81 : 1)); T.upload(p); }")
        release(COMBINE)
        want = "Add a signed file" if what == "removed" else "Input #8 ("
        test(f"Combine, the file {what} while it says Checking: what is there after the wait counts", waiting and want in text()
             and len(dialogs) == 1 and tx() is None and button(COMBINE) == IDLE, f"{waiting} {dialogs}")
    to_combine(51, False)
    page.evaluate("() => { document.getElementById('feeRate').value = '3'; window._fn.updateOutputPercentages(); }")
    accept[0] = False
    start(COMBINE)
    release(COMBINE)
    test("Combine, Checking, the question refused: nothing combined, button back", [t for t, _ in dialogs] == ["confirm"]
         and tx() is None and button(COMBINE) == IDLE, f"{dialogs} {button(COMBINE)}")
    accept[0] = True
    to_combine(201, False)
    start(COMBINE)
    note = [button(COMBINE)[0], page.text_content("#combineBusy")]
    page.evaluate("() => window._fn.resetAll()")
    release(COMBINE)
    test("Combine, 201 signatures: the line under the button too; a reset in the wait ends it", note == ["Checking 201 signatures…",
         "The page does not respond while it checks. Leave this tab open."] and tx() is None and not dialogs and button(COMBINE) == IDLE
         and page.text_content("#combineBusy") == "", f"{note} {dialogs}")
    sweep("T.coins('p2wpkh', 1001)", True)
    start(CREATE)
    waiting = button(CREATE)
    page.evaluate("() => window._fn.resetAll()")
    release(CREATE)
    test("Create, 1,001 keys: how long it takes", waiting == ["Signing 1,001 coins, about a minute…", True]
         and made() == NOTHING, f"{waiting} {dialogs}")
    for coins, want in ((1, "Signing 1 coin…"), (200, "Signing 200 coins…"), (201, "Signing 201 coins, about 10 seconds…"),
                        (434, "Signing 434 coins, about 10 seconds…"), (435, "Signing 435 coins, about 30 seconds…"),
                        (978, "Signing 978 coins, about 30 seconds…"), (979, "Signing 979 coins, about a minute…"),
                        (1630, "Signing 1,630 coins, about a minute…"), (1631, "Signing 1,631 coins, over a minute…")):
        got = page.evaluate("(n) => window._fn.signingLabel(n)", coins)
        test(f"signing label, {coins:,} coins", got == want, got)
    # ----------------------------------------------------------
    section("Large O2. Over 200 coins: a line under the button says the page will not respond")
    # ----------------------------------------------------------
    NOTE = "The page does not respond while it signs. Leave this tab open."
    # Everything that can be clicked, with its place on the page
    PLACES = """() => [...document.querySelectorAll('button, input, select, summary, label, a, .step')]
      .filter(e => e.offsetParent).map(e => { const r = e.getBoundingClientRect(); return [e.id, r.top + scrollY, r.left]; })"""

    def notes():
        return page.evaluate("() => [document.getElementById('createBusy').textContent, document.getElementById('combineBusy').textContent]")

    def moved(note):
        """Places with the line and without it."""
        with_line = page.evaluate(PLACES)
        page.evaluate("(id) => { document.getElementById(id).textContent = ''; }", note)
        page.wait_for_timeout(300)  # a button comes back through its transition
        return [with_line, page.evaluate(PLACES)]

    sweep("T.coins('p2wpkh', 201)", True)
    page.evaluate("(sel) => T.watchFirst(sel)", CREATE)
    page.click(CREATE)
    settle(CREATE)
    first = page.evaluate("() => T.firstNote")
    test("Create, 201 keys: the line is shown and painted before the first signature", first == [NOTE, True, True], f"{first}")
    test("Create: the line is gone after success", made() == [201, False, True] and notes() == ["", ""], f"{made()} {notes()}")
    sweep("T.coins('p2wpkh', 201)", True)
    start(CREATE)
    held = [notes(), signed()]
    covered = page.is_visible("#softwareSignerOverrideLabel")
    places = moved("createBusy")
    covered = [covered, page.is_visible("#softwareSignerOverrideLabel")]
    page.evaluate("() => window._fn.resetAll()")
    after = notes()
    release(CREATE)
    test("Create: what the line covers is hidden only while it is there", covered == [False, True], f"{covered}")
    test("Create: showing and removing the line moves nothing", places[0] == places[1] and len(places[0]) > 5,
         f"{[p for p in zip(*places) if p[0] != p[1]][:3]}")
    test("Create, reset in the wait: the line is gone at once", held == [[NOTE, ""], 0] and after == ["", ""]
         and notes() == ["", ""] and made() == NOTHING, f"{held} {after} {notes()}")
    sweep("T.coins('p2wpkh', 201)", True)
    start(CREATE)
    held = notes()
    page.fill("#feeRate", "")
    release(CREATE)
    test("Create, an error after the wait: the line is gone", held == [NOTE, ""] and "Enter a fee rate" in text()
         and notes() == ["", ""] and made() == NOTHING, f"{held} {notes()} {dialogs}")
    sweep("T.coins('p2wpkh', 200)", True)
    start(CREATE)
    held = notes()
    page.evaluate("() => window._fn.resetAll()")
    release(CREATE)
    test("control: 200 coins get no line", held == ["", ""], f"{held}")
    sweep("T.coins('p2wpkh', 201)")
    start(CREATE)
    held = notes()
    release(CREATE)
    test("control: a PSBT only is not signed, so no line", held == ["", ""] and made() == UNSIGNED, f"{held} {made()}")
    to_combine(202)
    page.evaluate("(sel) => T.watchFirst(sel)", COMBINE)
    page.click(COMBINE)
    settle(COMBINE)
    first = page.evaluate("() => T.firstNote")
    test("Combine, 201 keys here: the line is shown and painted before the first signature", first == [NOTE, True, True], f"{first}")
    test("Combine: Back to Create, under the line, is hidden by the first signature", page.evaluate("() => T.firstCovered") == "hidden",
         page.evaluate("() => T.firstCovered"))
    test("Combine: the line is gone after success", tx() is not None and notes() == ["", ""], f"{notes()} {dialogs}")
    to_combine(202)
    start(COMBINE)
    held = [notes(), signed()]
    covered = page.is_visible("#backToCreate")
    places = moved("combineBusy")
    covered = [covered, page.is_visible("#backToCreate")]
    page.click("#psbtList button")
    release(COMBINE)
    test("Combine: what the line covers is hidden only while it is there", covered == [False, True], f"{covered}")
    test("Combine: showing and removing the line moves nothing", places[0] == places[1] and len(places[0]) > 5,
         f"{[p for p in zip(*places) if p[0] != p[1]][:3]}")
    test("Combine, an error after the wait: the line is gone", held == [["", NOTE], 0] and "Add a signed file or scan a QR code first." in text()
         and notes() == ["", ""] and signed() == 0, f"{held} {notes()} {dialogs}")
    AGAIN = ["#combinedDone", "#combinedRawToggle"]
    to_combine(202)
    page.click(COMBINE)
    settle(COMBINE)
    page.evaluate("() => T.again()")
    shown = [page.is_visible(s) for s in AGAIN]
    start(COMBINE)
    covered = [page.is_visible(s) for s in AGAIN]
    release(COMBINE)
    test("Combine again: the earlier result, under the line, is hidden only while it is there",
         shown == [True, True] and covered == [False, False] and [page.is_visible(s) for s in AGAIN] == [True, True], f"{shown} {covered} {dialogs}")
    to_combine(202)
    start(COMBINE)
    held = notes()
    click(".step-indicator .step >> nth=0")
    after = notes()
    dialogs.clear()
    release(COMBINE)
    test("Combine, reset in the wait: the line is gone at once", held == ["", NOTE] and after == ["", ""]
         and notes() == ["", ""] and signed() == 0, f"{held} {after} {notes()}")

    # ----------------------------------------------------------
    section("Large N. One POST at a time, and a Broadcast button that always comes back")
    # ----------------------------------------------------------
    BROADCAST = "#broadcastTx"
    READY, SENDING = ["Send now via mempool.space (testnet4)", False], ["Sending…", True]

    def one_click(p=None):
        """A finished one-click Create whose Broadcast button can be used."""
        sweep("T.coins('p2wpkh', 1)", True, on=p)
        create(p)
        (p or page).wait_for_timeout(900)
        srv["posts"].clear()

    def again():
        """Click Broadcast twice more, with the mouse and past the disabled button."""
        r = page.evaluate("() => { const r = document.getElementById('broadcastTx').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }")
        page.mouse.click(*r)
        page.evaluate("() => { document.getElementById('broadcastTx').onclick(new MouseEvent('click')); }")
        page.wait_for_timeout(200)

    for what, status, body in (("sent", 200, None), ("rejected", 400, "min relay fee not met")):
        srv["hold_post"] = True
        one_click()
        click(BROADCAST)
        waiting = button(BROADCAST)
        again()
        count = len(srv["posts"])
        # Leaving the card and coming back starts the 700 ms again; that must not enable it
        click("#backToCreate")
        click("#nextToBroadcast")
        page.wait_for_timeout(900)
        still = button(BROADCAST)
        txid = answer_post(status, body)
        said = card()["result"]
        page.wait_for_timeout(700)
        test(f"clicked again while the first is on its way ({what}): one POST, the button says so, then it is back",
             count == 1 and waiting == still == SENDING and button(BROADCAST) == READY
             and said.startswith(f"Broadcasted TXID:\n{txid}" if status == 200 else "Broadcast REJECTED"), f"{count} {waiting} {still} {said} {button(BROADCAST)}")
    for how in ("network failure", "timeout"):
        srv["hold_post"] = True
        one_click()
        if how == "timeout":
            page.evaluate("""() => { window.REAL_TIMEOUT = AbortSignal.timeout; window.REAL_FETCH = window.fetch;
              const asked = new WeakMap(); window.POST_MS = [];
              AbortSignal.timeout = ms => { const s = window.REAL_TIMEOUT.call(AbortSignal, 600); asked.set(s, ms); return s; };
              window.fetch = (url, how) => { if (how && how.method === 'POST' && String(url).endsWith('/tx')) window.POST_MS.push(asked.get(how.signal));
                return window.REAL_FETCH(url, how); }; }""")
        click(BROADCAST)
        waiting = button(BROADCAST)
        if how == "timeout":
            page.wait_for_timeout(1000)
            limits = page.evaluate("() => { AbortSignal.timeout = window.REAL_TIMEOUT; window.fetch = window.REAL_FETCH; return window.POST_MS; }")
            test("the POST is given exactly two minutes", limits == [120000], f"{limits}")
            for _, rt in srv["posts"]:
                rt.abort()  # already given up by the page; ends the mock's handler
        elif srv["posts"]:
            srv["posts"][0][1].abort()
        page.wait_for_timeout(1000)
        told, back, left = list(dialogs), button(BROADCAST), card()["result"]
        srv["hold_post"] = False
        click(BROADCAST)
        test(f"{how}: outcome said to be open, the keys stay, the same transaction can be sent again", waiting == SENDING and back == READY
             and len(told) == 1 and told[0][1].startswith("No answer within 2 minutes: the outcome is unknown.\n\n" if how == "timeout"
                                                          else "Broadcast may have failed: Failed to fetch\n\n")
             and "Look up the TXID first, or press \"Send now\" again." in told[0][1] and txid_of(tx()) in told[0][1]
             and left.startswith(f"TXID:\n{txid_of(tx())}") and "its outcome is unknown" in left
             and ("2 minutes" in left) is (how == "timeout") and [h for h, _ in srv["posts"]] == [tx()] * 2
             and card()["result"].startswith("Broadcasted TXID:"), f"{waiting} {back} {told} {left} {len(srv['posts'])} {card()}")

    def attempt(status, body=None, before_answer=lambda: None):
        """One click on Broadcast, answered with this; status None: the connection is lost."""
        srv["posts"].clear()
        srv["hold_post"] = True
        dialogs.clear()
        page.click(BROADCAST)  # waits until the button is enabled
        for _ in range(50):
            if srv["posts"]:
                break
            page.wait_for_timeout(20)
        rt = srv["posts"][0][1]
        before_answer()
        if status is None:
            rt.abort()
        else:
            rt.fulfill(status=status, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=body or txid_of(tx()))
        page.wait_for_timeout(300)
        srv["hold_post"] = False
        return card()["result"]

    def holds():
        """Keys and intent still there."""
        return keys_held(), page.evaluate("() => !!window._fn.intentSnapshot")

    def leaked():
        return page.evaluate("(said) => COINS.some(k => said.includes(k.kp.toWIF()))", text() + card()["result"])

    one_click()  # every answer below leaves this one transaction to be sent again
    for status, body in ((500, "<html>Error</html>"), (502, "<html>Bad Gateway</html>"), (408, "Request Timeout"), (None, None)):
        older = attempt(400, "min relay fee not met")
        said = attempt(status, body)
        test(f"rejected, then {f'HTTP {status}' if status else 'no answer'}: an unknown outcome, REJECTED is gone; keys and intent stay",
             older.startswith("Broadcast REJECTED") and said.startswith(f"TXID:\n{txid_of(tx())}")
             and "unknown" in said and (f"HTTP {status}" if status else "Failed to fetch") in said and len(dialogs) == 1
             and "reject" not in (said + text()).lower() and holds() == ([True], True) and not leaked(), f"{older} {said} {dialogs} {holds()}")
    KNOWN = ("txn-already-known", "txn-same-nonwitness-data-in-mempool",
             "bitcoin-cli sendrawtransaction failed (rc=27): error code: -27\nerror message:\nTransaction outputs already in utxo set",
             'sendrawtransaction RPC error: {"code":-27,"message":"Transaction already in block chain"}',
             "Transaction outputs already in utxo set", "TXN-ALREADY-IN-MEMPOOL")
    for words in KNOWN:
        said = attempt(400, words)
        test(f"the node has it already ({words[-45:]}): said with the TXID, not rejected, keys and intent stay",
             said.startswith(f"The node already has this transaction.\n\nTXID:\n{txid_of(tx())}") and len(dialogs) == 1
             and "reject" not in (said + text()).lower() and "unknown" not in text() and holds() == ([True], True) and not leaked(), f"{said} {dialogs} {holds()}")
    for status, words in ((400, "txn-mempool-conflict"), (400, "min relay fee not met"), (403, "Forbidden")):
        said = attempt(status, words)
        test(f"control: HTTP {status} {words} stays a rejection, nothing about spent coins", said == f"Broadcast REJECTED (HTTP {status}):\n{words}"
             and dialogs == [("alert", f"Broadcast rejected by the node (HTTP {status}):\n\n{words}")], f"{said} {dialogs}")
    SPENT = "Not accepted: the node says that these coins are already spent, or it does not know them. "
    EARLIER = "An earlier attempt may have gone through."
    LIMITS = ((429, "It gets too many requests: wait a few minutes before you try again."), (413, "The transaction is too large for it. Use your own node under Backend, or sweep fewer coins at once."))
    # Missing or spent inputs: the first attempt may have worked and been mined since
    MISSING = ("bad-txns-inputs-missingorspent", "missing-inputs", "Inputs missing or spent",
               'sendrawtransaction RPC error: {"code":-25,"message":"Missing inputs"}')
    for before, status, body in (("first answer", 400, "min relay fee not met"), ("after HTTP 504", 504, "timed out after 60s"), ("after no answer", None, None)):
        for words in MISSING if status == 400 else MISSING[:1]:
            older = attempt(status, body)
            said = attempt(400, words)
            more = SPENT + EARLIER + f" Look up this TXID before you try again.\n\nTXID:\n{txid_of(tx())}\n\nThe node said (HTTP 400): {words}"
            test(f"{words[-45:]}, {before}: not accepted, perhaps because this transaction was sent, with the TXID; keys and intent stay",
                 ("its outcome is unknown" in older) is (status != 400) and said == more
                 and dialogs == [("alert", more)] and holds() == ([True], True)
                 and page.evaluate("() => document.getElementById('broadcastTx').classList.contains('btn-success')"), f"{older} {said} {dialogs} {holds()}")
    # The server's limits, not the node's answer
    for status, why in LIMITS:
        said = attempt(status, "sorry")
        more = (f"Not sent: the server refused the request (HTTP {status}). {why} {EARLIER} Look up this TXID before you try again."
                f"\n\nTXID:\n{txid_of(tx())}\n\nThe server said: sorry")
        test(f"HTTP {status} after earlier attempts: not sent, not called a rejection; the earlier attempt is not forgotten; keys and intent stay",
             said == more and dialogs == [("alert", more)] and holds() == ([True], True), f"{said} {dialogs} {holds()}")
    # Two POSTs of one TXID at once: the same coins signed again, so another signature. The
    # server refuses one of them; the other may be out, whichever is answered first.
    for status, _ in LIMITS:
        for order in ("refusal first", "refusal last"):
            one_click()
            hexes = page.evaluate("""() => { const F = window._fn, tx = window._bitcoin.Transaction.fromHex(F.finalTxHex);
              const sig = window._Buffer.from(tx.ins[0].witness[0]); sig[20] ^= 1; tx.ins[0].witness[0] = sig;
              return [F.finalTxHex, tx.toHex()]; }""")
            srv["hold_post"] = True
            for h in hexes:
                page.evaluate("(h) => { window._fn.finalTxHex = h; window._fn.showCard('cardBroadcast'); }", h)
                page.click(BROADCAST)
                page.wait_for_timeout(200)
            both = [h for h, _ in srv["posts"]] == hexes and txid_of(hexes[0]) == txid_of(hexes[1])
            answers = [(srv["posts"][0][1], status, "sorry"), (srv["posts"][1][1], 504, "timed out")]
            dialogs.clear()
            for rt, code, body in answers if order == "refusal first" else answers[::-1]:
                rt.fulfill(status=code, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=body)
                page.wait_for_timeout(300)
            refusal = [m for _, m in dialogs if f"HTTP {status}" in m]
            said = attempt(400, MISSING[0])
            test(f"HTTP {status} for one of two POSTs of a TXID ({order}): the other attempt is not forgotten",
                 both and len(refusal) == 1 and EARLIER in refusal[0] and said.startswith(SPENT + EARLIER), f"{both} {refusal} {said}")
    one_click()
    said = attempt(200, "queued")
    told = f"TXID:\n{txid_of(tx())}\n\nThis transaction may or may not have been broadcast: its outcome is unknown."
    test("a 200 without a TXID while the transaction is shown: an unknown outcome, with the TXID; keys and intent stay",
         said.startswith(told) and said.endswith("The node did not return a TXID. It said: queued") and dialogs == [("alert", said)]
         and holds() == ([True], True) and not leaked(), f"{said} {dialogs} {holds()}")
    # The first attempt for a transaction: nothing of this page can have gone through
    for status, why in LIMITS:
        one_click()
        said = attempt(status, "sorry")
        more = f"Not sent: the server refused the request (HTTP {status}). {why}\n\nThe server said: sorry"
        test(f"HTTP {status}, first attempt: not sent, keys and intent stay",
             said == more and dialogs == [("alert", more)] and holds() == ([True], True), f"{said} {dialogs} {holds()}")
        said = attempt(400, MISSING[0])
        more = (SPENT + "Another transaction may have spent them, or this one was already sent. Look up this TXID before you try again."
                f"\n\nTXID:\n{txid_of(tx())}\n\nThe node said (HTTP 400): {MISSING[0]}")
        test(f"spent coins, only an HTTP {status} before: no earlier attempt is blamed",
             said == more and dialogs == [("alert", more)] and holds() == ([True], True), f"{said} {dialogs} {holds()}")

    # The TXID is a link to the public explorer, for its users only
    def link_line():
        """The links in the result line, and its text both ways."""
        return page.evaluate("""() => { const line = document.getElementById('broadcastResult');
          return [[...line.querySelectorAll('a')].map(a => [a.textContent, a.getAttribute('href'), a.target, a.rel]), line.innerText, line.textContent]; }""")

    RESULTS = (("spent coins", 400, MISSING[0]), ("no TXID", 200, "queued"), ("no answer", None, None), ("sent", 200, None))
    EXPLORER = {"testnet": "https://mempool.space/testnet4/tx/", "mainnet": "https://mempool.space/tx/"}
    PRIVATE = (("a custom backend", "testnet", "() => window._fn.setBackendOverride('testnet', 'http://127.0.0.1:9')"),
               ("mempool.space entered as a custom backend", "mainnet", "() => window._fn.setBackendOverride('mainnet', 'https://mempool.space/api')"),
               ("a page served by server.py", "testnet", "() => { window._fn.serverMode = true; }"),
               ("regtest", "regtest", "() => {}"))
    undo = """() => { window._fn.serverMode = false; delete window.__OFFLINE_BUILD__;
      ['mainnet', 'testnet'].forEach(n => window._fn.setBackendOverride(n, null)); }"""
    for net, url in EXPLORER.items():
        page.select_option("#network", net)
        one_click()
        for what, status, body in RESULTS:
            attempt(status, body)
            txid = txid_of(tx())
            links, said, content = link_line()
            test(f"{net}, {what}: the TXID links to its page on mempool.space, the text is as without a link",
                 links == [[txid, url + txid, "_blank", "noopener noreferrer"]] and f"TXID:\n{txid}" in said
                 and content == said.replace("\n", ""), f"{links} {said} {content}")
        said = link_line()
        attempt(400, "min relay fee not met")
        test(f"{net}, sent and clicked again: the line and its link stay", link_line() == said and "TXID stays on the page" in text(), f"{link_line()} {dialogs}")
    for who, net, setup in PRIVATE:
        page.select_option("#network", net)
        one_click()
        page.evaluate(setup)
        page.evaluate("() => window._fn.updateBackendSummary()")  # as Apply does
        if who == "a custom backend":
            said = attempt(413, "sorry")
            test("HTTP 413 from the user's own server: not told to use their own node", "Raise the upload limit of your server, or" in said
                 and "under Backend" not in said, said)
        for what, status, body in RESULTS:
            attempt(status, body)
            txid = txid_of(tx())
            links, said, content = link_line()
            test(f"{who}, {what}: the TXID is not a link", links == [] and f"TXID:\n{txid}" in said
                 and content == said.replace("\n", ""), f"{links} {said}")
        page.evaluate(undo)
    page.select_option("#network", "testnet")
    for what, first, then in (("private when it was sent", PRIVATE[0][2], undo), ("private when it is answered", "() => {}", PRIVATE[0][2]),
                              ("offline build", "() => {}", "() => { window.__OFFLINE_BUILD__ = true; }")):
        srv["hold_post"] = True
        one_click()
        page.evaluate(first)
        page.evaluate("() => window._fn.updateBackendSummary()")  # as Apply does
        click(BROADCAST)
        page.evaluate(then)
        txid = answer_post(200)
        links, said, _ = link_line()
        test(f"{what}: no link", links == [] and said == f"Broadcasted TXID:\n{txid}", f"{links} {said}")
        page.evaluate(undo)
    srv["hold_post"] = False
    one_click()
    for where, words in (("end", "bitcoin-cli sendrawtransaction " + "ab" * 5000 + " failed (rc=26): error code: -26\nerror message:\nmin relay fee not met"),
                         ("start", "min relay fee not met " + "ab" * 5000)):
        said = attempt(400, words)
        test(f"a long rejection with the reason at its {where}: shortened, the reason stays", said.startswith("Broadcast REJECTED (HTTP 400):\n")
             and all("min relay fee not met" in m and " … " in m and len(m) < 400 for m in (said, text())), f"{len(said)} {said[:400]}")

    # The page breaks while the answer is shown
    def broken(times, status, body=None, what="innerText"):
        """attempt(), with the first `times` uses of the result line after the POST throwing."""
        fault = lambda: page.evaluate("""([times, what]) => { let n = 0; const line = document.getElementById('broadcastResult');
          const own = Object.getOwnPropertyDescriptor((what === 'innerText' ? HTMLElement : Node).prototype, what);
          const use = (f, self, v) => { if (n++ < times) throw new Error('page broke'); return f.call(self, v); };
          Object.defineProperty(line, what, { configurable: true,
            get() { return what === 'innerText' ? own.get.call(this) : use(own.get, this); }, set(v) { use(own.set, this, v); } }); }""", [times, what])
        try:
            return attempt(status, body, fault)
        finally:
            page.evaluate("(what) => { delete document.getElementById('broadcastResult')[what]; }", what)

    for what, status, body in (("a rejection", 400, "min relay fee not met"), ("spent coins", 400, MISSING[0]), ("a gateway error", 502, "down"), ("no answer", None, None)):
        for times in (1, 99):
            older = attempt(400, "txn-mempool-conflict")
            said = broken(times, status, body)
            told = f"TXID:\n{txid_of(tx())}\n\nThis transaction may or may not have been broadcast: its outcome is unknown."
            test(f"the page breaks while it shows {what} ({'once' if times == 1 else 'every time'}): told as unknown with the TXID, keys and intent stay",
                 len(dialogs) == 1 and text().startswith(told) and (said.startswith(told) if times == 1 else said == older)
                 and holds() == ([True], True) and not leaked(), f"{said} {dialogs} {holds()}")
    for times in (1, 99):
        one_click()
        row = """() => [document.querySelector('#utxoContainer .wif-clear').style.display !== 'none', /accepted/.test(document.querySelector('#utxoContainer .wif-key').placeholder),
          document.getElementById('createPsbt').textContent]"""
        shown = [page.evaluate(row)]
        said = broken(times, 200)
        shown.append(page.evaluate(row))
        test(f"the page breaks while it shows the TXID ({'once' if times == 1 else 'every time'}): told as sent, never as unknown; the keys are dropped",
             len(dialogs) == 1 and text().startswith(f"TXID:\n{txid_of(tx())}\n\nThis transaction was broadcast") and "unknown" not in text() + said
             and said == (f"Broadcasted TXID:\n{txid_of(tx())}" if times == 1 else "") and holds() == ([False], False)
             and shown == [[True, True, "Sign and review (nothing is sent yet)"], [False, False, "Create transaction to sign"]], f"{said} {dialogs} {holds()} {shown}")
    one_click()
    sent = attempt(200)
    said = broken(1, 400, "min relay fee not met", "textContent")
    test("sent, clicked again, and the page breaks: not told as unknown, the TXID stays", sent.startswith("Broadcasted TXID:") and said == sent
         and [m for t, m in dialogs if t == "alert"] == [f"TXID:\n{txid_of(tx())}\n\nThis transaction was broadcast, but the page failed to show it."],
         f"{said} {dialogs}")
    one_click()
    sent = attempt(200)
    done = card()["done"]
    ready = sent == f"Broadcasted TXID:\n{txid_of(tx())}" and holds() == ([False], False)
    for what, status, body in (("already known", 400, "txn-already-known"), ("rejected", 400, "bad-txns-inputs-missingorspent"),
                               ("a gateway error", 502, "down"), ("no TXID", 200, "queued"), ("no answer", None, None)):
        said = attempt(status, body)
        told = [m for t, m in dialogs if t == "alert"]
        test(f"sent, then clicked again ({what}): the TXID stays", ready and said == sent and card()["done"] == done and len(told) == 1
             and ("TXID stays on the page" in told[0] or txid_of(tx()) in told[0]) and "outcome is unknown" not in told[0]
             and page.evaluate("() => document.getElementById('broadcastTx').classList.contains('btn-secondary')"), f"{ready} {said} {dialogs}")

    # An error on the page after the send says nothing about the send
    srv["hold_post"] = True
    sweep("T.coins('p2wpkh', 2)", True)
    create()
    page.wait_for_timeout(900)
    srv["posts"].clear()
    click(BROADCAST)
    page.evaluate("() => { document.querySelector('#utxoContainer [data-utxo]').querySelector = () => { throw new Error('page broke'); }; }")
    txid = answer_post(200)
    said = card()["result"]
    page.wait_for_timeout(500)
    test("the page breaks after a successful send: no failure told, both keys dropped", said == f"Broadcasted TXID:\n{txid}" and not dialogs
         and holds() == ([False, False], False) and button(BROADCAST) == READY, f"{said} {dialogs} {holds()}")
    srv["hold_post"] = False
    # A double-click on Broadcast itself, answered at once
    one_click()
    page.dblclick(BROADCAST, delay=20)
    page.wait_for_timeout(500)
    test("a double-click on Broadcast with a fast answer: one POST, the TXID stays", len(srv["posts"]) == 1
         and card()["result"].startswith("Broadcasted TXID:"), f"{len(srv['posts'])} {card()}")
    # A newer transaction is not held back by the send of an older one, nor is a new page
    for leave in ("newer", "reset"):
        srv["hold_post"] = True
        one_click()
        click(BROADCAST)
        old = list(srv["posts"])
        if leave == "newer":
            click("#backToCreate")
            page.fill("#feeRate", "5")
            create()
            page.wait_for_timeout(900)
        else:
            one_click()
        now = button(BROADCAST)
        srv["posts"].clear()
        click(BROADCAST)
        mine = [h for h, _ in srv["posts"]] == [tx()] and len(old) == 1 and old[0][0] != tx()
        dialogs.clear()
        old[0][1].fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, body=txid_of(old[0][0]))
        page.wait_for_timeout(1000)
        own = button(BROADCAST)
        answer_post()
        test(f"{leave} transaction during a send: it can be sent, and the older answer does not free its button", now == READY and mine
             and own == SENDING and card()["result"].startswith("Broadcasted TXID:"), f"{now} {mine} {own} {card()}")
    srv["hold_post"] = False

    # The 700 ms always end
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    held = [button(BROADCAST)[1]]
    page.wait_for_timeout(200)
    click("#backToCreate")
    click("#nextToBroadcast")  # shown again, about 1 s after the first time
    held.append(button(BROADCAST)[1])
    page.wait_for_timeout(700)
    test("shown again: held back again, then ready", held == [True, True] and button(BROADCAST) == READY, f"{held} {button(BROADCAST)}")
    for how in ("hidden tab", "no frames", "reset", "network switch"):
        sweep("T.coins('p2wpkh', 1)", True)
        if how == "hidden tab":
            page.evaluate("() => Object.defineProperty(document, 'hidden', { value: true, configurable: true })")
        elif how == "no frames":
            page.evaluate("() => { window.RAF = window.requestAnimationFrame; T.noFrames(); }")
        create()
        held = button(BROADCAST)[1]
        if how == "reset":
            page.evaluate("() => window._fn.resetAll()")
        elif how == "network switch":
            page.select_option("#network", "mainnet")
        page.wait_for_timeout(1000)
        now = button(BROADCAST)
        page.evaluate("() => { delete document.hidden; if (window.RAF) window.requestAnimationFrame = window.RAF; }")
        want = ["Send now via mempool.space", False] if how == "network switch" else READY
        test(f"{how}: the button does not stay disabled", held and now == want, f"{held} {now}")
        page.select_option("#network", "testnet")
    # The time that ran out in a hidden tab does not count
    sweep("T.coins('p2wpkh', 1)", True)
    page.evaluate("() => Object.defineProperty(document, 'hidden', { value: true, configurable: true })")
    create()
    page.wait_for_timeout(1000)
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    unseen = button(BROADCAST)
    srv["posts"].clear()
    page.evaluate("""() => { delete document.hidden; document.dispatchEvent(new Event('visibilitychange'));
      document.getElementById('broadcastTx').click(); }""")
    now = button(BROADCAST)
    page.wait_for_timeout(1000)
    test("a hidden tab is shown: 700 ms from then, an earlier click sends nothing", unseen == READY and now[1] and not srv["posts"]
         and button(BROADCAST) == READY, f"{unseen} {now} {len(srv['posts'])} {button(BROADCAST)}")
    # The section comes back while the card is on the screen
    sweep("T.coins('p2wpkh', 1)", True)
    create()
    click("#backToCreate")
    page.click("#addInputButton")
    page.evaluate("() => window._fn.updateStepLayout()")
    click("#nextToBroadcast")
    page.wait_for_timeout(900)
    before = [card()["broadcast"], button(BROADCAST)[1], bool(tx())]
    now = page.evaluate("""() => { [...document.querySelectorAll('#utxoContainer [data-utxo]')].pop().querySelector('.remove').click();
      return document.getElementById('broadcastTx').disabled; }""")
    shown = card()["broadcast"]
    page.wait_for_timeout(900)
    after = button(BROADCAST)
    stays = page.evaluate("() => [1, 2, 3].map(() => { window._fn.updateStepLayout(); return document.getElementById('broadcastTx').disabled; })")
    test("the Broadcast section appears again: 700 ms from then; further changes of the rows do not hold the button back",
         before == [False, False, True] and now and shown and after == READY and stays == [False] * 3, f"{before} {now} {shown} {after} {stays}")
    away = open_page(offline=True)
    sweep("T.coins('p2wpkh', 1)", True, on=away)
    away.evaluate("() => document.querySelector('.locktime-preset[data-mode=none]').click()")
    create(away)
    held = away.is_disabled(BROADCAST)
    away.wait_for_timeout(900)
    label = away.text_content(BROADCAST)
    away.click(BROADCAST)
    test("offline build: the same, and the click explains what to do", held and label.startswith("Copy / download")
         and away.text_content("#broadcastResult").startswith("Offline build") and away.is_enabled(BROADCAST), f"{held} {label}")
    away.context.close()

    # ----------------------------------------------------------
    section("Large O. A key pasted into an address field is not kept")
    # ----------------------------------------------------------
    kept = page.evaluate("""() => { const F = window._fn; T.sweep(T.coins('p2wpkh', 1), true);
      const set = Map.prototype.set, keys = [];
      Map.prototype.set = function (k, v) { keys.push(String(k)); return set.call(this, k, v); };
      const wif = T.key('p2wpkh').kp.toWIF(), address = T.key('p2wpkh').address, field = document.querySelector('#outputContainer .output-address');
      const sizes = [wif, address].map(v => { field.value = v; F.updateOutputPercentages(); return F.estimateVsize(); });
      Map.prototype.set = set;
      return [keys.some(k => k.includes(wif)), keys.some(k => k.includes(address)), sizes]; }""")
    test("the size of a valid address is remembered, a private key in that field is not", kept[:2] == [False, True] and kept[2][0] == kept[2][1], f"{kept}")
    page.context.close()

    # ----------------------------------------------------------
    section("Large P. Remove the smallest coins, and Undo")
    # ----------------------------------------------------------
    page = open_page()
    page.evaluate("""() => {
      const F = window._fn, el = id => document.getElementById(id);
      const R = window.R = {
        rows: () => [...document.querySelectorAll('#utxoContainer [data-utxo]')],
        field: (row, i) => row.querySelectorAll('input')[i],
        // [kind, value] pairs -> rows. Transactions are not needed to choose coins.
        fill: (list, tip = '0') => {
          F.resetAll();
          document.querySelector(`.tip-preset[data-pct="${tip}"]`).click();
          list.forEach(([kind, value], i) => { const k = T.key(kind);
            F.addFetchedInput((i + 1).toString(16).padStart(64, 'a'), 0, value, k.spk, k.address); });
          R.finish();
        },
        finish: () => {
          document.querySelector('#outputContainer .output-address').value = T.key('p2wpkh').address;
          el('feeRate').value = '1';
          F.updateOutputPercentages();
          F.updateStepLayout();
        },
        // Extra outputs, so that a few coins are already too many. They leave with .extra.
        outputs: count => {
          const row = document.querySelector('#outputContainer [data-output]'), all = document.createDocumentFragment();
          const address = T.key('p2wpkh').address;
          for (let i = 0; i < count; i++) {
            const copy = row.cloneNode(true);
            copy.classList.add('extra');
            copy.querySelector('.output-address').value = address;
            copy.querySelector('.output-wipe').checked = false;
            copy.querySelector('.output-value').value = '';
            all.append(copy);
          }
          el('outputContainer').append(all);
          F.updateOutputPercentages();
        },
        // The promised order, worked out apart from the page's code.
        order: () => { const size = { 76: 148, a9: 91, '00': 68, 51: 58 };
          return R.rows().map((row, i) => ({ row, i, value: +R.field(row, 2).value, size: size[R.field(row, 3).value.slice(0, 2)] }))
            .sort((a, b) => a.value - b.value || b.size - a.size || a.i - b.i).map(c => c.row); },
        label: () => { const b = el('removeSmallest'); return b.checkVisibility({ visibilityProperty: true }) ? b.textContent : null; },
        offered: () => el('undoRemove').checkVisibility({ visibilityProperty: true }),
        note: () => el('removedNote').textContent,
        // Everything a row or label shows or holds, keys included.
        state: () => [...el('utxoContainer').children].map(e => [e.outerHTML, F.getRowWif(e),
          ...[...e.querySelectorAll('input')].map(i => `${i.value}|${i.readOnly}`)]),
      };
    }""")
    REMOVE, UNDO = "#removeSmallest", "#undoRemove"
    for left_over in ("asked", "held", "posts", "utxo"):
        srv[left_over].clear()
    srv["hold_post"] = srv["hold_tip"] = False

    def number(label):
        """The number on the button."""
        if label == "Remove the smallest coin":
            return 1
        found = re.fullmatch(r"Remove the ([\d,]+) smallest coins", label or "")
        return int(found.group(1).replace(",", "")) if found else 0

    def swap(sel):
        """Click it as a second, separate click: the page ignores one right after the swap."""
        page.wait_for_timeout(550)
        page.click(sel)

    def minimal(name, coins_js, tip, expected=None):
        """The button's number is what it removes, in the promised order, and one fewer is too few."""
        page.evaluate(f"() => {{ R.fill({coins_js}, '{tip}'); R.want = R.order(); R.all = R.rows(); }}")
        label = page.evaluate("() => R.label()")
        n = number(label)
        about = page.evaluate("() => { const e = document.querySelector('.smallest-coins'); return e && e.textContent; }")
        page.click(REMOVE, timeout=3000) if n else None
        got = page.evaluate("""([n, about]) => { const F = window._fn, here = new Set(R.rows()), want = new Set(R.want.slice(0, n));
          const gone = R.all.filter(r => !here.has(r));
          const sats = gone.reduce((s, r) => s + +R.field(r, 2).value, 0);
          return { gone: gone.length, right: gone.every(r => want.has(r)), size: F.estimateVsize(), left: R.label(), note: R.note(), sats,
            about, warning: !!document.querySelector('#feeCalc .too-large'), tip: document.getElementById('tipSats').value,
            unclaimed: F.getAvailableSats() - (+document.getElementById('tipSats').value || 0) - +document.querySelector('.output-value').value }; }""", [n, about])
        swap(UNDO)
        fewer = page.evaluate("""n => { R.want.slice(0, n - 1).forEach(r => r.remove()); window._fn.updateOutputPercentages();
          return window._fn.estimateVsize(); }""", max(n, 1))
        test(f"{name}: removes the number it says, the smallest first, and one fewer would not fit",
             n > 0 and got["gone"] == n and got["right"] and got["size"] <= 100000 < fewer and expected in (None, n), f"{label} {got} {fewer}")
        test(f"{name}: tip and Wipe follow, the warning goes, the line says what was removed",
             got["left"] is None and not got["warning"] and got["unclaimed"] == 0
             and got["note"].startswith(f"Removed {n:,} coin{'' if n == 1 else 's'} worth {got['sats']:,} sats."), f"{got}")
        test(f"{name}: the line above the button gives their sum", got["about"] == (
             f"The smallest coin is worth {got['sats']:,} sats." if n == 1
             else f"The {n:,} smallest coins are worth {got['sats']:,} sats together."), f"{got}")
        return got

    KINDS = "['p2wpkh', 'p2tr', 'p2pkh', 'p2sh-p2wpkh']"
    MIXED = f"Array.from({{ length: 1200 }}, (_, i) => [{KINDS}[i * 7 % 4], 5000 + i * 7919 % 9000])"
    minimal("mixed types and amounts, no tip", MIXED, "0")
    got = minimal("mixed types and amounts, 0.99% tip", MIXED, "0.99")
    test("the percentage tip is that of the coins that are left", int(got["tip"] or 0) > 294, f"{got}")
    # 100,083 vB. One P2WPKH less is 100,015, but the tip then falls below dust: 99,984.
    got = minimal("a tip that disappears with the removed coin", "[...Array.from({ length: 1469 }, () => ['p2wpkh', 20]), ['p2tr', 20], ['p2tr', 300]]", "0.99", 1)
    test("that tip is gone", got["tip"] == "", f"{got}")
    # Without a SegWit coin beside them, 675 P2PKH coins are 169 vB smaller.
    minimal("the only SegWit coin beside legacy coins", "[['p2wpkh', 600], ...Array.from({ length: 675 }, (_, i) => ['p2pkh', 1000 + i])]", "0", 1)
    page.evaluate("() => { R.fill([...Array.from({ length: 1466 }, (_, i) => ['p2wpkh', i < 700 ? 900 : 100]), ['p2tr', 100], ['p2pkh', 100], ['p2pkh', 100], ['p2wpkh', 100]]); R.all = R.rows(); }")
    n = number(page.evaluate("() => R.label()"))
    page.click(REMOVE)
    gone = page.evaluate("() => { const here = new Set(R.rows()); return R.all.flatMap((r, i) => here.has(r) ? [] : [i]); }")
    test("equal amounts: the ones that take more room first, then the upper one", n == 2 and gone == [1467, 1468], f"{n} {gone}")
    page.evaluate("() => { R.fill([...Array.from({ length: 1470 }, () => ['p2wpkh', 100])]); R.all = R.rows(); }")
    page.click(REMOVE)
    gone = page.evaluate("() => { const here = new Set(R.rows()); return R.all.flatMap((r, i) => here.has(r) ? [] : [i]); }")
    note = page.evaluate("() => [R.note(), document.getElementById('removedNote').getAttribute('role')]")
    test("equal in all: from the top; one coin is told in the singular", gone == [0]
         and note == ["Removed 1 coin worth 100 sats. To sweep it too, add it again for a second transaction.", "status"], f"{gone} {note}")

    # Coins and rows of every sort, already too many beside 3,215 outputs. Two coins must go.
    def few(kinds="['p2wpkh', 'p2wpkh', 'p2wpkh', 'p2wpkh', 'p2wpkh', 'p2wpkh']"):
        page.evaluate(f"""() => {{ const F = window._fn;
          window.COINS = {kinds}.flatMap((t, i) => T.coins(t, 1, 0, 100000 + (i - 2) ** 2));
          F.resetAll();
          document.querySelector('.tip-preset[data-pct="0"]').click();
          COINS.forEach(k => F.addFetchedInput(k.txid, k.vout, k.value, k.spk, k.address, null, k.kp.toWIF()));
          R.finish(); R.outputs(3214); }}""")
        srv["txs"] = dict(page.evaluate("() => COINS.map(k => [k.txid, k.prev.toHex()])"))
        srv["tx"] = lambda txid, n: (200, {}, srv["txs"].get(txid, ""))
        dialogs.clear()
        accept[0] = True

    def take():
        """Press Remove; the removed rows stay reachable for the test as GONE."""
        page.wait_for_timeout(550)  # a click soon after the last removal or Undo is ignored
        page.evaluate("() => { R.all = R.rows(); }")
        page.click(REMOVE)
        return page.evaluate("""() => { const here = new Set(R.rows()); window.GONE = R.all.filter(r => !here.has(r));
          return [GONE.length, GONE.filter(r => window._fn.getRowWif(r)).length, R.offered()]; }""")

    # [rows whose key can still be read, rows marked as having one, text left in a key field, Undo offered]
    HELD = """() => [GONE.filter(r => window._fn.getRowWif(r)).length, GONE.filter(r => r.hasAttribute('data-has-wif')).length,
      GONE.filter(r => r.querySelector('.wif-key').value).length, R.offered()]"""

    # --- exact restoration
    few()
    before = page.evaluate("""() => { const F = window._fn, box = document.getElementById('utxoContainer'), rows = R.rows();
      const label = text => { const l = document.createElement('div'); l.className = 'utxo-source-label';
        l.append(text, document.createElement('span')); return l; };
      // Every row under a label of its own but the first, so removing one empties its label.
      rows.forEach((r, i) => { if (i) box.insertBefore(label(`From: ${i} `), r); });
      const k = T.key('p2wpkh'), origin = { xpub: 'vpubTEST', path: "m/84'/1'/0'/0/3", pubkey: '02'.padEnd(66, '1'), xfp: '0f056943' };
      F.addFetchedInput('c'.repeat(64), 7, 3, k.spk, k.address, origin);
      const imported = R.rows().pop();
      imported.querySelector('.hw-toggle').click();
      imported.querySelector('.wif-toggle').click();
      imported.querySelector('.wif-key').value = 'cUnfinished';
      F.addInput(null, 'd'.repeat(64), '1', '4', k.spk);
      box.querySelectorAll('.utxo-source-label span').forEach((s, i) => { s.textContent = `as fetched ${i}`; });
      F.updateOutputPercentages();
      window.EL = [...box.children];
      return R.state(); }""")
    took = take()
    away_rows = page.evaluate("() => [GONE.map(r => R.field(r, 2).value), EL.length - document.getElementById('utxoContainer').children.length, document.querySelectorAll('.utxo-source-label').length]")
    totals = page.evaluate("() => [...document.querySelectorAll('.utxo-source-label span')].map(s => s.textContent)")
    typed = page.evaluate("() => GONE.some(r => r.querySelector('.wif-key').value === 'cUnfinished')")
    swap(UNDO)
    after = page.evaluate("() => R.state()")
    same = page.evaluate("() => { const now = [...document.getElementById('utxoContainer').children]; return now.length === EL.length && now.every((e, i) => e === EL[i]); }")
    test("removal: an emptied source label goes, the others are counted again",
         took[0] >= 3 and "3" in away_rows[0] and "4" in away_rows[0] and "100000" in away_rows[0]
         and away_rows[1:] == [6, 3] and len(totals) == 3 and all("BTC (" in t for t in totals) and typed, f"{took} {away_rows} {totals}")
    test("Undo: the same rows and labels at their places, with fields, keys, origin, open parts and totals", same and after == before,
         f"{same} {[(a[0][:200], b[0][:200]) for a, b in zip(before, after) if a != b][:2]}")
    test("Undo: the warning and the button are back, the line is gone",
         page.evaluate("() => [R.note(), R.offered()]") == ["", False] and page.is_visible(REMOVE))

    few()
    ids = page.evaluate("() => COINS.map(k => k.txid)")
    took = take()
    swap(UNDO)
    page.evaluate("() => { document.querySelectorAll('.extra').forEach(e => e.remove()); window._fn.updateOutputPercentages(); }")
    create()
    signed = page.evaluate("() => { const t = window._fn.finalTxHex; return t && window._bitcoin.Transaction.fromHex(t).ins.map(i => window._Buffer.from(i.hash).reverse().toString('hex')); }")
    test("after Undo every coin is signed with its own key", took == [2, 2, True] and signed == ids, f"{took} {signed} {dialogs}")

    # --- while the page asks something, neither button works, and no other work starts
    few()
    accept[0] = False
    PRESS = """(id) => { const n = R.rows().length; document.querySelector('.step-indicator .step').click();
      const open = document.getElementById('pageDialog').open;
      for (const b of [id, 'createPsbt', 'combinePsbt', 'broadcastTx']) document.getElementById(b).click();
      return [open, R.rows().length === n]; }"""
    did = [page.evaluate(PRESS, "removeSmallest"), len(dialogs)]
    took = take()
    page.wait_for_timeout(550)
    did += [page.evaluate(PRESS, "undoRemove"), len(dialogs), page.evaluate(HELD)]
    test("with a question open, Remove, Undo, Create, Combine and Broadcast do nothing; the offer stays",
         did == [[True, True], 1, [True, True], 2, [2, 2, 0, True]] and took == [2, 2, True], f"{did} {took} {dialogs}")
    page.fill("#feeRate", "1200")
    page.evaluate("() => { document.querySelector('#outputContainer .output-wipe').checked = false; }")
    dialogs.clear()
    create()
    asked_no = [len(dialogs), page.evaluate(HELD), page.evaluate("() => window._fn.finalTxHex")]
    test("Create asks and the answer is no: the offer stays", asked_no[0] == 1 and asked_no[1:] == [[2, 2, 0, True], None], f"{asked_no} {dialogs}")
    accept[0] = True
    swap(UNDO)
    test("and Undo puts the coins back", page.evaluate("() => R.rows().length") == 6)

    # --- the offer's end, and the keys
    few()
    took = take()
    page.evaluate("""() => { const o = document.querySelector('#outputContainer .output-value'); o.dispatchEvent(new Event('input', { bubbles: true }));
      document.querySelector('.tip-preset[data-pct="0.5"]').click(); document.querySelector('.tip-preset[data-pct="0"]').click(); }""")
    page.fill("#feeRate", "2")
    held = page.evaluate(HELD)
    swap(UNDO)
    test("a change of outputs, tip or fee rate leaves the offer, and Undo works everything out again", took == [2, 2, True]
         and held == [2, 2, 0, True] and page.evaluate("() => R.rows().length") == 6 and page.evaluate("() => window._fn.getAvailableSats() === +document.querySelector('.output-value').value"), f"{took} {held}")

    def fetch():
        srv["utxo"].clear()
        page.fill("#fetchAddress", page.evaluate("() => T.key('p2tr').address"))
        page.click("#fetchUtxosBtn")

    def combine(uploaded=True):
        if uploaded:
            page.evaluate("() => { window._fn.psbtAccumulator.push({ data: window._Buffer.from('70736274ff', 'hex'), source: 'File', label: 'a' }); }")
        page.evaluate("() => window._fn.showCard('cardBroadcast')")
        page.evaluate("() => { document.getElementById('combineSection').style.display = ''; }")
        page.click("#combinePsbt")

    def second_removal():
        page.evaluate("() => { R.old = GONE; R.outputs(5); }")
        page.wait_for_timeout(550)
        page.click(REMOVE)

    def fits():
        page.evaluate("() => { document.querySelectorAll('.extra').forEach(e => e.remove()); window._fn.updateOutputPercentages(); }")

    # The last column: the note stays.
    ENDS = [("+ Add a coin by hand", lambda: page.click("#addInputButton"), False),
            ("a removed row", lambda: page.locator("#utxoContainer .remove").first.click(), False),
            ("an edited row", lambda: (page.locator("#utxoContainer .wif-toggle").first.click(), page.locator("#utxoContainer .wif-key").first.type("c")), True),
            ("Clear key", lambda: (page.locator("#utxoContainer .wif-toggle").first.click(), page.locator("#utxoContainer .wif-clear").first.click()), True),
            ("a fetch", fetch, True), ("Create", lambda: (fits(), create()), True), ("Combine", combine, False),
            ("Reset", lambda: page.click(".step-indicator .step >> nth=0"), False),
            ("a network change", lambda: page.select_option("#network", "mainnet"), False)]
    GONE_NOW = " Undo is no longer available."
    for name, end, stays in ENDS:
        few()
        took = take()
        page.evaluate("() => { GONE[0].querySelector('.wif-key').value = 'cHalf'; }")
        end()
        held = page.evaluate(HELD)
        note = page.evaluate("() => R.note()")
        rows_left = page.evaluate("() => R.rows().length")
        page.wait_for_timeout(550)
        page.evaluate("() => document.getElementById('undoRemove').click()")
        test(f"{name} ends the offer: no key is left in the removed rows, and Undo does nothing", took == [2, 2, True]
             and held == [0, 0, 0, False] and page.evaluate("() => R.rows().length") == rows_left
             and (note.startswith("Removed 2 coins worth") and note.endswith("for a second transaction." + GONE_NOW) and note.count(GONE_NOW) == 1 if stays else note == ""), f"{took} {held} {note!r}")
        if name == "a network change":
            page.select_option("#network", "testnet")
    few()
    took = take()
    second_removal()
    old = page.evaluate("() => [R.old.filter(r => window._fn.getRowWif(r)).length, R.offered(), R.rows().length]")
    note = page.evaluate("() => R.note()")
    swap(UNDO)
    test("a second removal: Undo is for that one, and the first rows' keys are gone", took[0] == 2 and old == [0, True, 2]
         and page.evaluate("() => R.rows().length") == 4, f"{took} {old}")
    test("its note says that these are more coins", re.match(r"Removed 2 more coins worth [\d,]+ sats\. To sweep them too, add them again for a second transaction\.$", note), note)

    few()
    took = take()
    combine(uploaded=False)
    page.evaluate("() => window._fn.showCard('cardCreate')")
    held = page.evaluate(HELD)
    note = page.evaluate("() => R.note()")
    swap(UNDO)
    test("Combine with nothing uploaded leaves the offer and the note", took == [2, 2, True] and held == [2, 2, 0, True] and note.startswith("Removed 2 coins")
         and "Add a signed file or scan a QR code first." in text() and page.evaluate("() => R.rows().filter(r => window._fn.getRowWif(r)).length") == 6, f"{took} {held} {note!r} {dialogs}")

    # Reset with a scanner that fails to stop
    few()
    took = take()
    KEYS = "() => [R.here.length, R.here.filter(r => window._fn.getRowWif(r) || r.hasAttribute('data-has-wif')).length, R.rows().length]"
    page.evaluate("() => { R.here = R.rows(); }")
    here = [page.evaluate(KEYS)]
    page.evaluate("() => { Object.defineProperty(document.getElementById('qrVideo'), 'srcObject', { configurable: true, get: () => null, set() { R.threw = true; throw new Error('scanner'); } }); }")
    page.click('#stepIndicator .step[data-step="1"]')  # answers its question, unlike a locator's click
    held = page.evaluate(HELD)
    threw = page.evaluate("() => { delete document.getElementById('qrVideo').srcObject; return R.threw; }")
    test("Reset while stopping a scanner fails: the removed rows' keys are gone all the same", took == [2, 2, True] and threw is True and held == [0, 0, 0, False], f"{took} {threw} {held}")
    here.append(page.evaluate(KEYS))
    test("and so are the rows still on the page, with theirs", here == [[4, 4, 4], [4, 0, 0]], f"{here}")

    # A fetch takes empty rows away: a key typed in one goes with it.
    few()
    page.click("#addInputButton")
    page.evaluate("() => { R.empty = R.rows().pop(); }")
    page.locator("#utxoContainer .wif-toggle").last.click()
    page.locator("#utxoContainer .wif-key").last.fill(page.evaluate("() => COINS[0].kp.toWIF()"))
    had = page.evaluate("() => !!window._fn.getRowWif(R.empty)")
    took = take()
    address = page.evaluate("() => T.key('p2tr').address")
    srv["utxo"] = {address: (200, json.dumps([{"txid": "f" * 64, "vout": 0, "value": 5000, "status": {"confirmed": True}}]))}
    page.evaluate("() => { R.empty.querySelector('.wif-key').value = 'cHalf'; }")
    page.fill("#fetchAddress", address)
    page.click("#fetchUtxosBtn")
    page.wait_for_function("() => !R.empty.isConnected")
    test("and blanks the text in its key field", page.evaluate("() => R.empty.querySelector('.wif-key').value") == "")
    test("a fetch that takes an empty row away drops the key typed in it, and ends the offer", had and took[0] == took[1] >= 2 and took[2]
         and page.evaluate("() => !window._fn.getRowWif(R.empty)") and page.evaluate(HELD) == [0, 0, 0, False] and page.evaluate("() => R.note()") == "", f"{had} {took} {page.evaluate(HELD)}")
    srv["utxo"].clear()


    # A broadcast answered while newer coins are on the page.
    for name, late in (("a confirmed broadcast", ""), ("one that is answered after its transaction left the page", "window._fn.finalTxHex = null;")):
        few()
        fits()
        create()
        srv["hold_post"] = True
        srv["posts"].clear()
        page.click("#broadcastTx")
        page.wait_for_timeout(200)
        page.evaluate("() => { window._fn.showCard('cardCreate'); R.outputs(3214); LATE }".replace("LATE", late))
        took = take()
        held = page.evaluate(HELD)
        body, rt = srv["posts"][0]
        rt.fulfill(status=200, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=txid_of(body))
        page.wait_for_timeout(600)
        srv["hold_post"] = False
        test(f"{name} ends the offer too, and the note goes", took == [2, 2, True] and held == [2, 2, 0, True]
             and page.evaluate(HELD) == [0, 0, 0, False] and page.evaluate("() => R.note()") == "", f"{took} {held} {page.evaluate(HELD)}")

    def answer_post():
        body, rt = srv["posts"].pop()
        rt.fulfill(status=200, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=txid_of(body))
        page.wait_for_timeout(600)
        srv["hold_post"] = False

    def broadcast_held():
        srv["hold_post"] = True
        srv["posts"].clear()
        page.evaluate("() => window._fn.showCard('cardBroadcast')")
        page.click("#broadcastTx")
        page.wait_for_timeout(200)
        page.evaluate("() => window._fn.showCard('cardCreate')")

    few()
    fits()
    create()
    page.evaluate("() => { window._fn.showCard('cardCreate'); R.outputs(3214); }")
    took = take()
    broadcast_held()
    swap(UNDO)
    held = page.evaluate("() => [R.rows().length, R.rows().filter(r => window._fn.getRowWif(r)).length]")
    answer_post()
    left = page.evaluate("() => [R.rows().length, R.rows().filter(r => window._fn.getRowWif(r) || r.hasAttribute('data-has-wif')).length]")
    test("removed, sent, then Undo before the answer: a confirmed broadcast leaves no key of a sent coin", took == [2, 2, True]
         and held == [6, 6] and left == [6, 0] and "Broadcasted TXID" in page.text_content("#broadcastResult"), f"{took} {held} {left} {dialogs}")

    few()
    fits()
    create()
    broadcast_held()
    few()  # starts with a reset
    took = take()
    answer_post()
    held = page.evaluate(HELD)
    note = page.evaluate("() => R.note()")
    if page.evaluate("() => R.offered()"):
        swap(UNDO)
    test("an answer from before a reset does not touch the offer on the new page", took == [2, 2, True] and held == [2, 2, 0, True] and note.startswith("Removed 2 coins")
         and "was broadcast" in text() and page.evaluate("() => R.rows().filter(r => window._fn.getRowWif(r)).length") == 6, f"{took} {held} {note!r} {dialogs}")

    # A Broadcast that spends the removed coins and is refused, or has no clear answer
    for status, answer, told in ((503, "Bad gateway", "outcome is unknown"), (400, "min relay fee not met", "REJECTED")):
        few()
        fits()
        create()
        page.evaluate("() => { window._fn.showCard('cardCreate'); R.outputs(3214); }")
        took = take()
        note = page.evaluate("() => R.note()")
        broadcast_held()
        srv["posts"].pop()[1].fulfill(status=status, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body=answer)
        page.wait_for_timeout(500)
        srv["hold_post"] = False
        held = page.evaluate(HELD)
        same = page.evaluate("() => R.note()") == note
        swap(UNDO)
        test(f"a Broadcast answered with {status}: note and Undo stay, and Undo works", took == [2, 2, True] and held == [2, 2, 0, True] and same
             and note.startswith("Removed 2 coins") and told in page.text_content("#broadcastResult")
             and page.evaluate("() => [R.rows().length, R.rows().filter(r => window._fn.getRowWif(r)).length]") == [6, 6], f"{took} {held} {note!r} {dialogs}")

    # A lookup that was already waiting when the coins were removed
    few()
    srv["hold_utxo"] = True
    srv["held_utxo"].clear()
    fetch()
    page.wait_for_timeout(200)
    took = take()
    held = page.evaluate(HELD)
    ready = len(srv["held_utxo"])
    srv["held_utxo"].pop().fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"},
                                   body=json.dumps([{"txid": "f" * 64, "vout": 0, "value": 5000, "status": {"confirmed": True}}]))
    srv["hold_utxo"] = False
    page.wait_for_function("() => R.rows().length === 5")
    test("a fetch begun before the removal adds its coins and ends the offer; the note goes", ready == 1 and took == [2, 2, True] and held == [2, 2, 0, True]
         and page.evaluate(HELD) == [0, 0, 0, False] and page.evaluate("() => R.note()") == "", f"{ready} {took} {held} {page.evaluate(HELD)}")

    few()
    took = take()
    page.evaluate("() => { GONE[0].querySelector('.wif-key').remove(); }")
    page.click("#addInputButton")
    test("a removed row without a key field does not keep the others' keys", took == [2, 2, True] and page.evaluate(HELD.replace("r.querySelector('.wif-key').value", "false")) == [0, 0, 0, False],
         f"{took}")

    # A Create that is refused before anything is built costs nothing.
    REFUSED = [("at once, for a mistyped row", "() => { R.field(R.rows()[0], 1).value = '0zz'; }", "output index"),
               ("after its waits, for the outputs", "() => {}", "Output")]
    for name, spoil, why in REFUSED:
        few()
        took = take()
        page.evaluate(spoil)
        create()
        held = page.evaluate(HELD)
        nothing = made()
        swap(UNDO)
        test(f"a Create refused {name}: Undo is still there and works", took == [2, 2, True] and held == [2, 2, 0, True] and nothing == NOTHING
             and len(dialogs) == 1 and why.lower() in text().lower() and page.evaluate("() => R.rows().filter(r => window._fn.getRowWif(r)).length") == 6, f"{took} {held} {nothing} {dialogs}")

    few("['p2wpkh', 'p2wpkh', 'p2wpkh', 'p2wpkh', 'p2wpkh', 'p2pkh']")
    took = take()
    fits()
    srv["held"].clear()
    srv["tx"] = lambda txid, n: None
    page.click("#createPsbt")
    page.wait_for_function("() => document.getElementById('createPsbt').disabled")
    page.wait_for_timeout(600)
    during = page.evaluate("""() => { const u = document.getElementById('undoRemove'), all = R.rows().length, h = u.offsetHeight; u.click();
      return [R.offered(), h > 0, R.rows().length === all, GONE.filter(r => window._fn.getRowWif(r)).length === GONE.length]; }""")
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    for _, rt in srv["held"]:
        rt.fulfill(status=404, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body="Transaction not found")
    srv["held"].clear()
    page.wait_for_function("() => !document.getElementById('createPsbt').disabled")
    after = [page.evaluate("() => R.offered()"), made()[1:]]
    if page.evaluate("() => R.offered()"):
        swap(UNDO)
    test("while Create runs Undo is hidden and does nothing, and is back when that Create is refused", took[2] and during == [False, True, True, True]
         and after == [True, [False, False]] and page.evaluate("() => R.rows().filter(r => window._fn.getRowWif(r)).length") == 6, f"{took} {during} {after} {dialogs}")

    # Combine waits for its button to be painted above 50 coins.
    sweep("T.coins('p2wpkh', 51)", True)
    page.evaluate("() => { window._fn.clearRowWif(R.rows()[0]); window._fn.updateStepLayout(); }")
    create()
    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = true; }")
    psbt = page.evaluate("() => window._fn.lastPsbt && window._fn.lastPsbt.toHex()")
    page.evaluate("() => { window._fn.showCard('cardBroadcast'); }")
    page.set_input_files("#psbtFiles", files=[{"name": "a.psbt", "mimeType": "application/octet-stream", "buffer": bytes.fromhex(psbt or "")}])
    page.wait_for_timeout(300)
    page.evaluate("""() => { R.outputs(2200); while (!R.label2()) R.outputs(100); }""".replace("R.label2()", "document.querySelector('#feeCalc .too-large')"))
    page.evaluate("""() => { R.frame = window.requestAnimationFrame; R.timer = window.setTimeout; R.late = [];
      window.requestAnimationFrame = f => { R.late.push(f); return 0; };
      window.setTimeout = (f, ms, ...a) => ms === 200 ? (R.late.push(f), 0) : R.timer.call(window, f, ms, ...a); }""")
    page.click("#combinePsbt")
    during = page.evaluate("""() => { window._fn.showCard('cardCreate'); const b = document.getElementById('removeSmallest'), all = R.rows().length; b.click();
      return [document.getElementById('combinePsbt').disabled, R.label(), b.offsetHeight > 0, R.rows().length === all]; }""")
    page.evaluate("() => { window.requestAnimationFrame = R.frame; window.setTimeout = R.timer; R.late.forEach(f => f(0)); }")
    page.wait_for_function("() => !document.getElementById('combinePsbt').disabled")
    page.evaluate("() => window._fn.showCard('cardCreate')")
    after = page.evaluate("() => R.label()")
    test("while a Combine of 51 coins runs the button is hidden, does nothing and keeps its place", during == [True, None, True, True] and after is not None, f"{during} {after}")

    # --- when there is no button
    few()
    page.evaluate("() => R.outputs(100)")
    test("the outputs alone are too many: no button", page.evaluate("() => [R.label(), document.querySelector('#feeCalc .too-large').textContent.endsWith('Remove some outputs.')]") == [None, True])
    few()
    label = page.evaluate("() => R.label()")
    page.evaluate("() => { document.getElementById('feeRate').value = ''; window._fn.updateFeeCalc(); }")
    test("no button without the warning", label == "Remove the 2 smallest coins" and page.evaluate("() => R.label()") is None, f"{label}")
    few("['p2wpkh', 'p2wpkh', 'p2wpkh', 'p2pkh', 'p2wpkh', 'p2wpkh']")
    page.evaluate("() => { for (const e of [...document.querySelectorAll('.extra')].slice(0, 2)) e.remove(); window._fn.updateOutputPercentages(); }")
    before = page.evaluate("() => R.label()")
    srv["tx"] = lambda txid, n: None
    page.evaluate("""() => { const first = document.querySelector('.extra').parentNode; R.cut = [...document.querySelectorAll('.extra')].slice(0, 40);
      R.cut.forEach(e => e.remove()); window._fn.updateOutputPercentages(); }""")
    page.click("#createPsbt")
    page.wait_for_function("() => document.getElementById('createPsbt').disabled")
    page.evaluate("() => { document.getElementById('outputContainer').append(...R.cut); window._fn.updateOutputPercentages(); }")
    during = page.evaluate("() => { const b = document.getElementById('removeSmallest'), all = R.rows().length; b.click(); return [R.label(), b.offsetHeight > 0, R.rows().length === all]; }")
    srv["tx"] = lambda txid, n: (404, {}, "Transaction not found")
    for _, rt in srv["held"]:
        rt.fulfill(status=404, content_type="text/plain", headers={"Access-Control-Allow-Origin": "*"}, body="Transaction not found")
    srv["held"].clear()
    page.wait_for_function("() => !document.getElementById('createPsbt').disabled")
    after = page.evaluate("() => R.label()")
    test("while Create runs it is hidden and does nothing, but keeps its place", before and during == [None, True, True] and after == before, f"{before} {during} {after}")
    test("Create still refuses, and names the button", dialogs and dialogs[-1][1].startswith(f'Too large for one transaction. Open "Network fee" and use "{after}", or remove coins yourself')
         and page.evaluate("() => !window._fn.lastPsbt && !window._fn.finalTxHex"), f"{dialogs[-1:]}")

    # --- rows that are not complete
    BAD = {"value": (2, ("", "abc", "1e2", "-5", "1.5")), "txid": (0, ("", "ab", "g" * 64)), "output index": (1, ("", "0zz", "4294967296")), "script": (3, ("", "zz", "0014ab"))}
    for name, (field, texts) in BAD.items():
        wrong = []
        for text_ in texts:
            few()
            got = page.evaluate("""([field, text]) => { const F = window._fn, k = T.key('p2wpkh'); F.addInput(null, 'd'.repeat(64), '1', '1', k.spk);
              const row = R.BAD = R.rows().pop(); R.field(row, field).value = text; F.updateOutputPercentages(); return R.label(); }""", [field, text_])
            took = take()
            if not (number(got) == took[0] > 1 and page.evaluate("() => R.BAD.isConnected && window._fn.estimateVsize() <= 100000")):
                wrong.append((text_, got, took))
        test(f"a coin with a missing or invalid {name} is not picked, though it would be the smallest", not wrong, f"{wrong}")
    few()
    got = page.evaluate("""() => { const F = window._fn; R.rows().slice(1).forEach(r => { R.field(r, 0).value = ''; }); F.updateOutputPercentages();
      return [R.label(), document.querySelector('#feeCalc .too-large').textContent]; }""")
    test("too few complete coins to choose from: no button, and it says why", got[0] is None
         and got[1].endswith("Remove some coins. 5 incomplete coins: complete or remove them first."), f"{got}")
    old_words = page.evaluate("() => [window._fn.tooLargeProblem(), document.querySelector('#feeRateSummary .too-large').textContent, document.querySelector('.smallest-coins')]")
    test("without a button nothing points to one", old_words[0].startswith("Remove about ") and "of the 6 coins, and sweep those" in old_words[0]
         and old_words[1:] == ["\u26a0 too large to send", None], f"{old_words}")

    # --- pressing it
    few()
    lines = page.evaluate("""() => { const F = window._fn, k = T.key('p2pkh');
      const wif = window._ECPair.fromPrivateKey(window._Buffer.alloc(32, 9), { compressed: false, network: window._bitcoin.networks.testnet }).toWIF();
      F.addFetchedInput('e'.repeat(64), 0, 999999, k.spk, k.address, null, wif); F.updateOutputPercentages();
      const now = () => [document.getElementById('feeCalc').textContent, F.estimateVsize(), F.getAvailableSats() === +document.querySelector('.output-value').value];
      const before = now(); R.rows().pop().querySelector('.wif-clear').click(); return [before, now()]; }""")
    test("Clear key: the fee line and Wipe follow the smaller size", lines[0][1] - lines[1][1] == 32 and f"({lines[0][1]:,} vB" in lines[0][0]
         and f"({lines[1][1]:,} vB" in lines[1][0] and lines[1][2], f"{lines}")
    few()
    page.evaluate("""() => { R.wif = window._ECPair.fromPrivateKey(window._Buffer.alloc(32, 9), { compressed: false, network: window._bitcoin.networks.testnet }).toWIF();
      const k = T.key('p2pkh'); window._fn.addFetchedInput('e'.repeat(64), 0, 999999, k.spk, k.address, null, R.wif);
      const extra = [...document.querySelectorAll('.extra')].slice(0, 6); extra.forEach(e => e.remove()); window._fn.updateOutputPercentages(); }""")
    said = page.evaluate("() => { const l = R.label(), all = R.rows(); R.n = all.length; window._fn.clearRowWif(all.pop()); return l; }")
    page.click(REMOVE)
    now_says = page.evaluate("() => [R.n - R.rows().length, R.label()]")
    test("the size changed since the button was drawn: it corrects its number and removes nothing", number(said) - number(now_says[1]) == 1 and now_says[0] == 0, f"{said} {now_says}")
    few()
    page.dblclick(REMOVE)
    page.wait_for_timeout(100)
    twice = page.evaluate("() => [R.rows().length, R.offered()]")
    test("a double-click removes once and does not undo", twice == [4, True], f"{twice}")
    swap(UNDO)
    page.evaluate("() => { document.addEventListener('click', e => { R.last = [R.last && R.last[1], e.timeStamp]; }, true); }")
    for _ in range(5):  # on a busy computer the two presses can be too far apart to count as one
        page.wait_for_timeout(550)
        page.focus(REMOVE)
        page.keyboard.press("Enter")
        page.keyboard.press("Enter")
        if page.evaluate("() => R.last[1] - R.last[0] < 500"):
            break
    twice = page.evaluate("() => [R.rows().length, R.offered(), document.activeElement.id]")
    test("the same for Enter pressed twice, which reaches Undo", twice == [4, True, "undoRemove"], f"{twice}")
    swap(UNDO)
    page.wait_for_timeout(550)
    page.focus("#feeRate")
    page.keyboard.press("Tab")
    focus = "() => document.activeElement.id"
    keys = [page.evaluate(focus)]
    page.keyboard.press("Enter")
    keys.append((page.evaluate(focus), page.evaluate("() => R.rows().length")))
    page.wait_for_timeout(550)
    page.keyboard.press("Space")
    keys.append((page.evaluate(focus), page.evaluate("() => R.rows().length")))
    test("keyboard: Tab, Enter, then Undo and the button again have the focus", keys == ["removeSmallest", ("undoRemove", 4), ("removeSmallest", 6)], f"{keys}")
    page.evaluate("() => { document.getElementById('psbtResult').style.display = ''; }")
    page.wait_for_timeout(550)
    take()
    test("a PSBT made before is no longer shown", not page.is_visible("#psbtResult"))

    # --- the place of what follows
    TIP = "() => document.getElementById('tipToggle').getBoundingClientRect().top"
    moves = []
    for width in (360, 390, 820, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        few()
        page.evaluate("() => { document.getElementById('removeSmallest').scrollIntoView({ block: 'center' }); }")
        page.wait_for_timeout(600)
        before = page.evaluate(TIP)
        take()
        page.wait_for_timeout(100)
        down = page.evaluate(TIP) - before
        under = page.evaluate("() => { const r = document.getElementById('undoRemove').getBoundingClientRect(), n = document.getElementById('removedNote').getBoundingClientRect(); return r.top >= n.bottom && r.left === n.left; }")
        page.evaluate("() => { R.kept = R.rows()[0].querySelector('.wif-key'); R.kept.dispatchEvent(new Event('input', { bubbles: true })); }")
        page.wait_for_timeout(100)
        moves.append((width, round(down, 1), round(page.evaluate(TIP) - before, 1), under))
    test("Undo is under the note, and Tip does not rise to where the button was pressed", all(a > -1 and b > -1 and under for _, a, b, under in moves), f"{moves}")
    # Tip under the last thing that can be seen, after one removal, a second one and the end of the
    # offer. `low`: Tip from the lower edge of the button that was pressed, then how far it moved at that end.
    GAP = """() => { const seen = ['feeCalc', 'removeSmallest', 'removedNote', 'undoRemove'].map(id => document.getElementById(id))
        .filter(e => e.offsetHeight && getComputedStyle(e).visibility === 'visible').map(e => e.getBoundingClientRect().bottom);
      return document.getElementById('tipToggle').getBoundingClientRect().top - Math.max(...seen); }"""
    EDGE = "() => document.getElementById('removeSmallest').getBoundingClientRect().bottom"
    NOTE_GAP = "() => document.getElementById('undoRemove').getBoundingClientRect().top - document.getElementById('removedNote').getBoundingClientRect().bottom"
    gaps, above = [], []
    for width in (360, 390, 820, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        few()
        gap, low = [], []
        for again in (False, True):
            if again:
                page.evaluate("() => R.outputs(5)")
            page.evaluate("() => { document.getElementById('removeSmallest').scrollIntoView({ block: 'center' }); }")
            page.wait_for_timeout(600)
            edge = page.evaluate(EDGE)
            page.click(REMOVE)
            page.wait_for_timeout(100)
            gap.append(round(page.evaluate(GAP), 1))
            above.append((width, round(page.evaluate(NOTE_GAP), 1)))
            low.append(round(page.evaluate(TIP) - edge, 1))
        before = page.evaluate(TIP)
        page.evaluate("() => { R.rows()[0].querySelector('.wif-key').dispatchEvent(new Event('input', { bubbles: true })); }")
        gap.append(round(page.evaluate(GAP), 1))
        low.append(round(page.evaluate(TIP) - before, 1))
        gaps.append((width, gap, low))
    test("the space above Tip stays small: after each removal and after the offer's end", all(12 <= g <= (50 if width == 360 else 36) for width, gap, _ in gaps for g in gap), f"{gaps}")
    test("nor is the space just moved to above Undo", all(7 <= g <= 36 for _, g in above), f"{above}")
    test("and Tip never rises above the button that was pressed", all(min(low[:-1]) >= 0 and abs(low[-1]) <= 1 for _, _, low in gaps), f"{gaps}")
    print(f"    gap above Tip (removal, second, offer ended), Tip from the button's edge: {gaps}")
    few()
    take()
    fits()
    page.evaluate("() => { window._fn.clearRowWif(R.rows()[0]); document.getElementById('softwareSignerOverride').checked = true; window._fn.updateStepLayout(); }")
    page.evaluate("() => { document.getElementById('createPsbt').scrollIntoView({ block: 'center' }); }")
    where = "() => document.getElementById('createPsbt').getBoundingClientRect().top"
    before = page.evaluate(where)
    create()
    after = page.evaluate(where)
    test("a Create that ends the offer stays under the pointer", abs(after - before) <= 1 and made()[1] is True
         and page.evaluate("() => [R.offered(), R.note().endsWith('no longer available.')]") == [False, True], f"{before} {after} {dialogs}")
    # Typing in a row: that row does not move, though the section below it gets smaller.
    few()
    take()
    page.locator("#utxoContainer .wif-toggle").first.click()
    page.locator("#utxoContainer .wif-key").first.focus()
    where = "() => R.rows()[0].getBoundingClientRect().top"
    before = page.evaluate(where)
    page.keyboard.type("c")
    after = page.evaluate(where)
    test("a row being typed in does not move when that ends the offer", after == before and not page.evaluate("() => R.offered()"), f"{before} {after}")
    page.set_viewport_size({"width": 1280, "height": 720})
    touch = open_page(viewport={"width": 820, "height": 1000}, has_touch=True, is_mobile=True)
    tall = [p.evaluate("""() => { const b = document.getElementById('removeSmallest'), u = document.getElementById('undoRemove');
      document.getElementById('feeRateBody').style.display = b.style.display = u.style.display = ''; b.textContent = document.getElementById('removedNote').textContent = 'x';
      return [b.offsetHeight, u.offsetHeight]; }""") for p in (touch, )]
    touch.context.close()
    test("a touch screen of any width: both are 44 px high", tall == [[44, 44]], f"{tall}")

    # --- many coins
    page.evaluate(f"() => R.fill(Array.from({{ length: 3000 }}, (_, i) => [{KINDS}[i % 4], 1000 + i * 7919 % 90000]), '0.99')")
    page.evaluate("() => { document.getElementById('removeSmallest').scrollIntoView({ block: 'center' }); }")
    page.wait_for_timeout(700)
    top = "() => Math.round(document.getElementById('feeRateGroup').getBoundingClientRect().top)"
    tops = [page.evaluate(top)]
    TIMED = """id => { const from = performance.now(); document.getElementById(id).click(); const done = performance.now();
      document.body.offsetHeight; return [done - from, performance.now() - from, R.rows().length]; }"""
    out = page.evaluate(TIMED, "removeSmallest")
    page.wait_for_timeout(700)
    tops.append(page.evaluate(top))
    back = page.evaluate(TIMED, "undoRemove")
    page.wait_for_timeout(300)
    tops.append(page.evaluate(top))
    print(f"    3,000 rows: removing {3000 - out[2]:,} took {out[0]:.0f} ms ({out[1]:.0f} with layout), undo {back[0]:.0f} ms ({back[1]:.0f})")
    test("3,000 rows: removing and undoing take well under a second", 500 < out[2] < 2000 and back[2] == 3000 and max(out[1], back[1]) < 1000, f"{out} {back}")
    test("the fee section stays where it is on the screen", max(tops) - min(tops) <= 2, f"{tops}")
    page.context.close()


def backend_sections(browser, base):
    """Whose server the page talks to: server.py --connect, a saved Backend, mempool.space."""
    site = base.rsplit("/", 1)[0]
    BRIDGE = {"mainnet": "mainnet", "testnet4": "testnet", "regtest": "regtest"}  # chain -> #network
    PUBLIC = {"mainnet": "https://mempool.space/api", "testnet": "https://mempool.space/testnet4/api",
              "regtest": "https://mempool.space/signet/api"}
    OWN = "http://127.0.0.1:9/api"
    ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")

    class Visit:
        """One page. `health` is /api/health's answer: a dict, None (404), "hold", "down" (the
        connection fails), a status, or the text of a page. `quick`: the page's limits for it
        and the pauses between are over at once; the page is not waited for. `broken`: the first
        pause throws, as an error in the page would.
        `asked` has every request that is not a static file of the page, /api/health apart."""

        def __init__(self, health, saved=None, url=base, quick=False, broken=False):
            self.origin = url.rsplit("/", 1)[0]
            self.health, self.held, self.asked = health, [], []
            self.utxos, self.txs, self.dialogs, self.accept = {}, {}, [], True
            self.fees = {}  # backend -> [fastest, half hour, hour]; else 3, 2, 1
            self.ctx = browser.new_context()
            page = self.page = self.ctx.new_page()
            page.add_init_script("""window.__TEST_MODE__ = true;
              window.addEventListener('storage', e => { if (window.DEAF) e.stopImmediatePropagation(); });""")  # before the page's own
            for net, backend in (saved or {}).items():
                page.add_init_script(f"localStorage.setItem('dustpan.backend.{net}', '{backend}');")
            # The page gives /api/health two seconds; these tests answer it when they are ready.
            page.add_init_script("""{ const limit = AbortSignal.timeout.bind(AbortSignal), later = window.setTimeout, quick = QUICK;
              window.LIMITS = [];
              AbortSignal.timeout = ms => {
                if (![2000, 5000, 8000].includes(ms)) return limit(ms);
                LIMITS.push(ms);
                return limit(quick ? 300 : ms === 2000 ? 60000 : ms); };
              if (quick) window.setTimeout = (f, ms, ...args) => later.call(window, f, ms === 1000 ? 50 : ms, ...args); }"""
                                 .replace("QUICK", json.dumps(quick)))
            if broken:
                page.add_init_script("""{ const later = window.setTimeout; let broke = false;
                  window.setTimeout = (f, ms, ...args) => { if (ms === 1000 && !broke) { broke = true; throw new Error('broken'); }
                    return later.call(window, f, ms, ...args); }; }""")
            on_dialog(page, lambda d: (self.dialogs.append((d.type, d.message)), d.accept() if self.accept else d.dismiss()))
            page.route("**/*", self.route)
            page.goto(url)
            page.wait_for_function("() => window._fn")
            page.evaluate("() => { window._fn.txRetryUnit = 1; }")
            if quick:
                page.evaluate(SIGNING_HELPERS_JS)
            elif health != "hold":
                self.detected()

        def detected(self):
            self.page.wait_for_function("() => window._fn.networkDetected", timeout=20000)
            self.page.evaluate(SIGNING_HELPERS_JS)
            self.page.wait_for_timeout(300)  # the fees and the height

        def answer_health(self, health):
            rt, self.health = self.held.pop(), health
            self.fulfil_health(rt)
            self.page.wait_for_function("() => window._fn.networkDetected", timeout=20000)

        def fulfil_health(self, rt):
            if self.health is None:
                return rt.fulfill(status=404, body="")
            if self.health == "down":
                return rt.abort()
            if isinstance(self.health, int):
                return rt.fulfill(status=self.health, body="")
            if isinstance(self.health, str):
                return rt.fulfill(status=200, content_type="text/html", body=self.health)
            return rt.fulfill(status=200, content_type="application/json", body=json.dumps(self.health))

        def route(self, rt, req):
            url = req.url
            if url == self.origin + "/api/health":
                if self.health == "hold":
                    self.held.append(rt)
                    return None
                return self.fulfil_health(rt)
            if url.startswith(("data:", "blob:")):
                return rt.continue_()
            if url.startswith(self.origin + "/") and not url.startswith(self.origin + "/api/"):
                if self.origin == site:
                    return rt.continue_()
                # The page under another host name, from the local server
                return rt.fulfill(response=rt.fetch(url=site + url[len(self.origin):]))
            self.asked.append(f"{req.method} {url}")
            cors = {"Access-Control-Allow-Origin": "*"}
            if req.method == "POST":
                return rt.fulfill(status=200, content_type="text/plain", headers=cors, body=txid_of(req.post_data))
            if url.endswith("/utxo"):
                address = url.split("/address/")[1].split("/")[0]
                if self.utxos.get(address) == "hold":
                    self.held.append(rt)
                    return None
                return rt.fulfill(status=200, content_type="application/json", headers=cors, body=json.dumps(self.utxos.get(address, [])))
            if url.endswith("/hex"):
                hexed = self.txs.get(url.split("/tx/")[1].split("/")[0])
                if hexed == "hold":
                    self.held.append(rt)
                    return None
                return rt.abort() if hexed == "down" else rt.fulfill(
                    status=200 if hexed else 404, content_type="text/plain", headers=cors, body=hexed or "Transaction not found")
            if url.endswith("/blocks/tip/height"):
                return rt.fulfill(status=200, content_type="text/plain", headers=cors, body="900000")
            if url.endswith("/v1/fees/recommended"):
                rates = self.fees.get(url[:-len("/v1/fees/recommended")], [3, 2, 1])
                return rt.fulfill(status=200, content_type="application/json", headers=cors, body=json.dumps(dict(zip(("fastestFee", "halfHourFee", "hourFee"), rates))))
            return rt.abort()

        def new_key(self, kind):
            """A throwaway key with one coin that every backend here knows."""
            k = self.page.evaluate("""(kind) => { const k = window.K = T.key(kind);
              return { address: k.address, wif: k.kp.toWIF(), txid: k.txid, prev: k.prev.toHex(), spk: k.spk }; }""", kind)
            self.utxos[k["address"]] = [{"txid": k["txid"], "vout": 0, "value": 100000}]
            self.txs[k["txid"]] = k["prev"]
            return k

        def fetch(self, what):
            self.page.fill("#fetchAddress", what)
            self.page.click("#fetchUtxosBtn")
            try:
                self.page.wait_for_function("() => /^(Added|No |Error|Could|Fetch c|This page|This network)/.test(document.getElementById('fetchStatus').textContent)", timeout=10000)
            except PlaywrightTimeoutError:
                pass  # the checks report it
            return self.page.text_content("#fetchStatus")

        def form(self):
            """The outputs for whatever inputs there are."""
            self.page.evaluate("""() => { document.getElementById('outputContainer').innerHTML = '';
              document.querySelector('.tip-preset[data-pct="0"]').click();
              window._fn.addOutput(null, T.key('p2wpkh').address, 90000);
              document.getElementById('feeRate').value = '90';
              window._fn.updateOutputPercentages(); }""")

        def sweep(self):
            """Fetch, Create with a legacy coin, and a broadcast. What came of each."""
            page = self.page
            legacy = self.new_key("p2pkh")
            self.txs[legacy["txid"]], prev = None, legacy["prev"]  # so that Create has to ask again
            said = [self.fetch(legacy["address"])[:7]]
            self.txs[legacy["txid"]] = prev
            self.form()
            page.click("#createPsbt")
            page.wait_for_timeout(500)
            psbt = page.evaluate("() => window._fn.lastPsbt ? window._fn.lastPsbt.data.inputs.map(i => !!i.nonWitnessUtxo) : []")
            page.evaluate("() => window._fn.resetAll()")
            said.append(self.fetch(self.new_key("p2wpkh")["wif"])[:7])
            self.form()
            page.click("#createPsbt")
            page.wait_for_function("() => window._fn.finalTxHex", timeout=10000)
            page.click("#broadcastTx")
            page.wait_for_timeout(400)
            sent = page.text_content("#broadcastResult").startswith("Broadcasted TXID:")
            links = page.locator("#broadcastResult a").count()
            page.evaluate("() => window._fn.resetAll()")
            return [said, psbt, sent, links]

        def kinds(self):
            return {re.sub(r"[0-9a-zA-Z]{26,}", "*", a.split(" ")[0] + " " + re.sub(r"^.*?/api/", "", a)) for a in self.asked}

        def elsewhere(self, backend):
            """The requests that did not go to this backend."""
            return [a for a in self.asked if not a.split(" ")[1].startswith(backend + "/")]

        def shows(self):
            return self.page.evaluate("""() => [document.getElementById('backendSummary').textContent,
              document.getElementById('broadcastTx').textContent,
              (() => { try { return window._fn.utxoFetchTimeoutMs(); } catch { return null; } })()]""")  # null: no backend yet

        def posts(self):
            return [a for a in self.asked if a.startswith("POST")]

        def detections(self):
            return self.page.evaluate("() => LIMITS.filter(ms => ms === 2000).length")

        def final(self):
            """A final transaction on the Broadcast card, by Combine."""
            self.new_key("p2wpkh")
            self.page.evaluate("() => { T.upload(T.sign(T.psbt(K), 0, K, 1)); window._fn.showCard('cardBroadcast'); }")
            self.page.click("#combinePsbt")
            self.page.wait_for_function("() => window._fn.finalTxHex", timeout=10000)
            self.dialogs.clear()

        def deaf(self):
            """From now on the page hears nothing of what other tabs save: as in the moment before it does."""
            self.page.evaluate("() => { window.DEAF = true; }")

        def other_tab(self, backend):
            """Another tab of this page applies this Backend for mainnet, or removes it (None)."""
            tab = self.ctx.new_page()
            tab.add_init_script("window.__TEST_MODE__ = true;")
            tab.route("**/*", self.route)
            tab.goto(self.page.url)
            tab.wait_for_function("() => window._fn")
            if self.health is None:
                tab.wait_for_function("() => window._fn.networkDetected", timeout=20000)
                tab.select_option("#network", "mainnet")
            if backend:
                tab.fill("#backendUrl", backend)
                tab.click("#backendApply")
                tab.wait_for_function("() => /^Connected/.test(document.getElementById('backendStatus').textContent)", timeout=10000)
            else:
                tab.click("#backendResetBtn")
            return tab

        def backend_status(self):
            return self.page.text_content("#backendStatus")

        def click_when(self, label):
            """Clicks Broadcast in the very moment its button gets this label."""
            self.page.evaluate("""(label) => { const b = document.getElementById('broadcastTx'); window.CLICKED = null;
              const o = new MutationObserver(() => { if (b.textContent !== label) return;
                o.disconnect(); CLICKED = b.disabled ? 'disabled' : 'enabled'; b.click(); });
              o.observe(b, { childList: true, characterData: true, subtree: true }); }""", label)

        def silent(self):
            """Waits until the page has given up on its own server."""
            try:
                self.page.wait_for_function("() => /did not answer/.test(document.getElementById('backendSummary').textContent)", timeout=5000)
            except PlaywrightTimeoutError:
                return False
            return True

        def button(self, text, sel="#broadcastTx"):
            try:
                self.page.wait_for_function("([sel, text]) => { const b = document.querySelector(sel); return !b.disabled && b.textContent === text; }",
                                            arg=[sel, text], timeout=5000)
            except PlaywrightTimeoutError:
                return False
            return True

        def close(self):
            for rt in self.held:  # Playwright prints a traceback for a route that nobody answered
                try:
                    rt.abort()
                except PlaywrightError:
                    pass  # the page has given up on it
            self.ctx.close()

    def bridge(chain):
        return {"status": "ok", "mode": "connect", "regtest": False, "chain": chain, "rpc_host": "127.0.0.1", "rpc_port": 1}

    ALL = {"GET v1/fees/recommended", "GET blocks/tip/height", "GET address/*/utxo", "GET tx/*/hex", "POST tx"}
    SWEPT = [["Added 1", "Added 1"], [True], True]
    OURS = "your node, through server.py (default)"

    # ----------------------------------------------------------
    section("Backend A. server.py --connect: everything goes to the user's node")
    # ----------------------------------------------------------
    for chain, net in BRIDGE.items():
        v = Visit(bridge(chain))
        did = v.sweep()
        test(f"{chain}: a fetch, Create with a legacy coin and a broadcast work, without a link to mempool.space", did == SWEPT + [0], f"{did} {v.dialogs}")
        test(f"{chain}: every kind of request reaches the bridge, none goes anywhere else",
             v.page.input_value("#network") == net and v.kinds() == ALL and v.elsewhere(site + "/api") == [], f"{v.kinds()} {v.elsewhere(site + '/api')[:5]}")
        test(f"{chain}: the page names the user's node, and waits as long as its scan takes",
             v.shows() == [OURS, "Send now via your node", 600000], f"{v.shows()}")
        v.page.click("#backendResetBtn")
        by_reset = v.page.text_content("#backendStatus")
        v.page.evaluate("() => window._fn.applyBackendOverride()")  # with an empty field
        test(f"{chain}: Backend Reset says where the requests go", by_reset == v.page.text_content("#backendStatus") == f"Reset to {OURS}.", by_reset)
        # Two keys' coins whose previous transactions the node does not have (no txindex)
        v.dialogs.clear()
        v.page.evaluate("""() => { document.getElementById('utxoContainer').innerHTML = '';
          for (let i = 0; i < 2; i++) T.addRow(T.key('p2wpkh'), true); }""")
        v.form()
        v.page.evaluate("() => { document.querySelector('#outputContainer .output-wipe').click(); }")
        v.page.click("#createPsbt")
        v.page.wait_for_timeout(500)
        test(f"{chain}: no question about amounts that mempool.space did not confirm",
             bool(v.page.evaluate("() => window._fn.finalTxHex")) and not any("mempool.space" in m or "double-checked" in m for _, m in v.dialogs), f"{v.dialogs}")
        v.page.evaluate("() => window._fn.resetAll()")
        coin = v.new_key("p2pkh")
        v.txs[coin["txid"]] = "down"
        v.page.evaluate("() => { window._fn.txRetryUnit = 400; T.addRow(K, true); }")
        v.form()
        v.page.click("#createPsbt")
        try:
            v.page.wait_for_function("() => document.getElementById('createPsbt').textContent === 'Your node: no answer, retrying…'", timeout=5000)
            named = True
        except PlaywrightTimeoutError:
            named = False
        test(f"{chain}: a node that does not answer is called your node", named, v.page.text_content("#createPsbt"))
        v.close()

        # A saved Backend wins over the bridge, and Reset gives the bridge back
        v = Visit(bridge(chain), {net: OWN})
        did = v.sweep()
        test(f"{chain}: a saved Backend wins over the bridge, for everything", did == SWEPT + [0] and v.kinds() == ALL
             and v.elsewhere(OWN) == [] and v.shows() == ["127.0.0.1:9", "Send now via your node", 15000], f"{did} {v.elsewhere(OWN)[:5]} {v.shows()}")
        v.asked.clear()
        v.page.click("#backendResetBtn")
        v.page.wait_for_timeout(300)
        test(f"{chain}: Reset goes back to the bridge", v.kinds() == {"GET v1/fees/recommended"} and v.elsewhere(site + "/api") == []
             and v.shows() == [OURS, "Send now via your node", 600000], f"{v.asked} {v.shows()}")
        v.close()

        # Another network picked by hand is not the bridged chain: its own default, never the bridge
        v = Visit(bridge(chain))
        for other in (n for n in PUBLIC if n != net):
            v.page.select_option("#network", other)
            v.page.wait_for_timeout(300)
            v.asked.clear()
            v.page.evaluate("() => window._fn.fetchTipHeight()")
            v.fetch(v.new_key("p2wpkh")["address"])
            name = {"mainnet": "", "testnet": " (testnet4)", "regtest": " (signet)"}[other]
            test(f"{chain} bridged, {other} picked by hand: mempool.space as without a bridge, and it says so",
                 v.kinds() == {"GET blocks/tip/height", "GET address/*/utxo"} and v.elsewhere(PUBLIC[other]) == []
                 and v.shows() == ["mempool.space (default)", f"Send now via mempool.space{name}", 15000], f"{v.asked} {v.shows()}")
            v.page.evaluate("() => window._fn.resetAll()")
        v.close()

    v = Visit(bridge("mainnet"), {"mainnet": site.replace("127.0.0.1", "localhost") + "/api/"})
    test("the bridge typed as a Backend, under its other local name: still given a scan's time", v.shows()[2] == 600000, f"{v.shows()}")
    v.close()
    v = Visit({"status": "ok", "mode": "regtest", "regtest": True, "rpc_port": 1})
    did = v.sweep()
    test("control: server.py --regtest is as before", did == SWEPT + [0] and v.kinds() == ALL and v.elsewhere(site + "/api") == []
         and v.shows()[1:] == ["Send now via regtest", 15000], f"{did} {v.elsewhere(site + '/api')[:5]} {v.shows()}")
    v.close()
    v = Visit(None)
    did = v.sweep()
    test("control: a plain local web server uses mempool.space", did == SWEPT + [1] and v.kinds() == ALL and v.elsewhere(PUBLIC["testnet"]) == []
         and v.shows() == ["mempool.space (default)", "Send now via mempool.space (testnet4)", 15000], f"{did} {v.elsewhere(PUBLIC['testnet'])[:5]} {v.shows()}")
    v.close()

    # ----------------------------------------------------------
    section("Backend B. Nothing is asked before the page knows whose server it is on")
    # ----------------------------------------------------------
    COUNT = "() => document.querySelectorAll('#utxoContainer [data-utxo]').length"
    for what in ("address", "WIF", "zpub", "typed coin", "Create", "Broadcast"):
        v = Visit("hold")
        page = v.page
        page.evaluate(SIGNING_HELPERS_JS)
        k = v.new_key("p2pkh" if what in ("address", "typed coin", "Create") else "p2wpkh")
        early = True
        if what in ("address", "WIF"):
            page.fill("#fetchAddress", k["address" if what == "address" else "wif"])
            page.click("#fetchUtxosBtn")
        elif what == "zpub":
            first = page.evaluate("""(z) => { const F = window._fn; F.openHdImport(z); F.hdState.selected.add('0/0'); F.hdRenderList();
              return F.hdDerive('p2wpkh', 0, 0).address; }""", ZPUB)
            v.utxos[first] = v.utxos[k["address"]]
            page.click("#hdImportGo")
        elif what == "typed coin":  # looked up when the field loses the focus
            page.click("#addInputButton")
            field = page.locator("#utxoContainer [data-utxo] input").first
            field.fill(k["txid"])
            field.blur()
        elif what == "Create":
            page.evaluate("() => T.addRow(K, true)")
            v.form()
            page.click("#createPsbt")
        else:
            page.evaluate("() => { T.upload(T.sign(T.psbt(K), 0, K, 1)); window._fn.showCard('cardBroadcast'); }")
            page.click("#combinePsbt")
            page.wait_for_timeout(1000)  # the button is held back for 700 ms anyway
            early = page.evaluate("""() => { const b = document.getElementById('broadcastTx');
              b.onclick(new MouseEvent('click')); return !!window._fn.finalTxHex && b.disabled && b.textContent === 'Looking for your node…'; }""")
        page.click("#refreshFees", force=True) if page.is_visible("#refreshFees") and what != "zpub" else None
        page.wait_for_timeout(500)
        waited = list(v.asked)
        test(f"{what}: while /api/health is unanswered no request leaves the page", len(v.held) == 1 and early and waited == []
             and not page.evaluate("() => window._fn.networkDetected"), f"{len(v.held)} {early} {waited}")
        v.answer_health(bridge("mainnet"))
        page.wait_for_timeout(500)
        if what == "Broadcast":
            page.click("#broadcastTx")
            page.wait_for_timeout(400)
        done, want = {
            "address": (page.evaluate(COUNT) == 1, "GET address/*/utxo"), "WIF": (page.evaluate(COUNT) == 1, "GET address/*/utxo"),
            "zpub": (page.evaluate(COUNT) == 1, "GET address/*/utxo"), "typed coin": (True, "GET tx/*/hex"),
            "Create": (bool(page.evaluate("() => window._fn.finalTxHex")), "GET tx/*/hex"),
            "Broadcast": (page.text_content("#broadcastResult").startswith("Broadcasted TXID:"), "POST tx")}[what]
        test(f"{what}: then it goes on, with the bridge alone", done and want in v.kinds() and "GET v1/fees/recommended" in v.kinds()
             and v.elsewhere(site + "/api") == [], f"{done} {v.kinds()} {v.elsewhere(site + '/api')[:5]} {v.dialogs}")
        v.close()

    # The bridge turns out to be for another network: what was started belongs to neither
    for what in ("address", "WIF", "typed coin"):
        v = Visit("hold")
        v.page.evaluate(SIGNING_HELPERS_JS)
        k = v.new_key("p2pkh" if what == "typed coin" else "p2wpkh")
        if what == "typed coin":
            v.page.evaluate("(txid) => { window._fn.fetchRawTx(txid).catch(() => {}); }", k["txid"])
        else:
            v.page.fill("#fetchAddress", k["address" if what == "address" else "wif"])
            v.page.click("#fetchUtxosBtn")
        v.page.wait_for_timeout(200)
        v.answer_health(bridge("testnet4"))
        v.page.wait_for_timeout(500)
        said = v.page.text_content("#fetchStatus")
        test(f"{what}, then the bridge is for testnet4: no backend is asked about it, nothing is added",
             v.kinds() == {"GET v1/fees/recommended", "GET blocks/tip/height"} and v.elsewhere(site + "/api") == [] and v.page.evaluate(COUNT) == 0
             and (what == "typed coin" or said.startswith("Search cancelled")), f"{v.asked} {said}")
        v.close()

    # The user keeps the network and the coins on the page: the fees still arrive
    v = Visit("hold")
    v.page.evaluate(SIGNING_HELPERS_JS)
    v.page.evaluate("() => T.addRow(T.key('p2wpkh'), true)")
    v.accept = False
    v.answer_health(bridge("testnet4"))
    v.page.wait_for_timeout(500)
    test("the switch to the bridged network is declined: the fees and the height are loaded for the network that stays",
         v.page.input_value("#network") == "mainnet" and v.page.evaluate(COUNT) == 1 and v.elsewhere(PUBLIC["mainnet"]) == []
         and v.kinds() == {"GET v1/fees/recommended", "GET blocks/tip/height"} and v.shows()[0] == "mempool.space (default)", f"{v.asked} {v.shows()}")
    v.close()

    # server.py --lan is opened by IP address. Any other name is a public site, which must not wait.
    v = Visit("hold", url="http://192.168.77.5:8000/index.html")
    v.page.wait_for_timeout(500)
    waited = list(v.asked)
    v.answer_health(bridge("mainnet"))
    v.page.wait_for_timeout(500)
    test("opened by IP address (--lan): waits too, then uses the bridge", waited == [] and v.asked != []
         and v.elsewhere("http://192.168.77.5:8000/api") == [], f"{waited} {v.asked}")
    v.close()
    v = Visit("hold", url="https://dustpan.byteapps.com/index.html")
    v.page.evaluate(SIGNING_HELPERS_JS)
    said = v.fetch(v.new_key("p2wpkh")["address"])
    test("dustpan.byteapps.com asks once", v.page.evaluate("() => LIMITS") == [2000])
    test("dustpan.byteapps.com does not wait for /api/health: fees and a lookup go out at once", len(v.held) == 1 and said.startswith("Added 1")
         and {"GET v1/fees/recommended", "GET address/*/utxo"} <= v.kinds() and v.elsewhere(PUBLIC["mainnet"]) == []
         and v.shows() == ["mempool.space (default)", "Send now via mempool.space", 15000], f"{said} {v.asked} {v.shows()}")
    v.held.pop().fulfill(status=404, body="")
    v.close()
    v = Visit("down", url="https://dustpan.byteapps.com/index.html")
    did = v.sweep()
    test("dustpan.byteapps.com, /api/health fails: as before, with mempool.space", did == SWEPT + [1] and v.elsewhere(PUBLIC["mainnet"]) == []
         and v.page.evaluate("() => LIMITS") == [2000], f"{did} {v.asked}")
    v.close()

    # ----------------------------------------------------------
    section("Backend C. This page's own server does not answer: nothing is sent, and the page says so")
    # ----------------------------------------------------------
    IP = "http://192.168.77.5:8000/index.html"
    ASK = "Ask this page's own server again"
    TOLD = ("This page's own server did not answer, so nothing was looked up. Click again, or enter a server under Backend. "
            "Reloading may help too, but it empties this page.")
    TOLD_HERE = ("This page's own server did not answer, so nothing is looked up. Enter a server here, or press \"Find coins\" or the button at the end of step 1 "
                 "to ask it again. Reloading may help too, but it empties this page.")  # in the Backend section
    TOLD_WIF = ("This page's own server did not answer, so nothing was looked up and the key was taken out of the field. Enter the key "
                "again and press \"Find coins\", or enter a server under Backend first. Reloading may help too, but it empties this page.")
    TOLD_BROADCAST = ("Not sent: this page's own server did not answer, so this click sent nothing.\n\nAsk again, or enter a server under "
                      "Backend. You can also download the transaction and send it another way. Reloading the page may help too, but it "
                      "removes this transaction, so download it first.")
    CHANGED = "Nothing was created.\n\nThe server under Backend changed meanwhile. Click again to go on."
    NOT_SENT = "This page's own server did not answer, so nothing was sent. Ask again, or download the transaction and send it another way."
    SILENT, PUBLIC_NOW = "none: this page's own server did not answer", "This network uses mempool.space. Click again to go on."
    for where, url in (("localhost", base), ("IP address", IP)):
        own = url.rsplit("/", 1)[0] + "/api"
        for fault in ("down", 500, "hold"):
            v, name = Visit(fault, url=url, quick=True), f"{where}, /api/health {fault}"
            page = v.page
            gave_up = v.silent()
            page.wait_for_timeout(200)
            test(f"{name}: three tries, then the Backend line and the Broadcast button say it", gave_up and page.evaluate("() => LIMITS") == [2000, 5000, 8000]
                 and v.shows()[:2] == [SILENT, ASK] and v.backend_status() == TOLD_HERE
                 and page.text_content("#broadcastResult") == "" and page.input_value("#network") == "mainnet" and v.asked == [],
                 f"{v.shows()} {page.evaluate('() => LIMITS')} {v.asked}")
            coin = v.new_key("p2wpkh")
            said = v.fetch(coin["address"])
            test(f"{name}: an address is not looked up, and the page says why", said == TOLD and v.asked == [], f"{said} {v.asked}")
            said = v.fetch(coin["wif"])
            test(f"{name}: nor a key's coins", said == TOLD_WIF and page.input_value("#fetchAddress") == "" and v.asked == [], f"{said} {v.asked}")
            first = page.evaluate("""(z) => { const F = window._fn; F.openHdImport(z); F.hdState.selected.add('0/0'); F.hdRenderList();
              return F.hdDerive('p2wpkh', 0, 0).address; }""", ZPUB)
            page.click("#hdImportGo")
            try:
                page.wait_for_function("(t) => document.getElementById('hdImportStatus').textContent === t", arg=TOLD, timeout=5000)
            except PlaywrightTimeoutError:
                pass  # the check reports it
            said = page.text_content("#hdImportStatus")
            test(f"{name}: nor an xpub's; Import can be pressed again", said == TOLD and page.is_enabled("#hdImportGo") and v.asked == [], f"{said} {v.asked}")
            v.utxos[first], v.health = v.utxos[coin["address"]], bridge("mainnet") if fault == 500 else fault
            if fault == 500:  # the server is back: Import goes on, with it alone
                page.click("#hdImportGo")
                page.wait_for_timeout(800)
                test(f"{name}, then it answers: Import goes on with the bridge alone", page.evaluate(COUNT) == 1 and v.elsewhere(own) == []
                     and "GET address/*/utxo" in v.kinds() and v.shows()[0] == OURS and v.backend_status() == "" and v.dialogs == [], f"{v.asked} {v.shows()} {v.dialogs}")
                v.close()
                v = Visit(fault, url=url, quick=True)
                page = v.page
                v.silent()
            else:
                page.click("#hdImportCancel")

            v.new_key("p2pkh")
            page.evaluate("() => { document.getElementById('utxoContainer').innerHTML = ''; T.addRow(K, true); }")
            v.form()
            page.click("#createPsbt")
            again = page.wait_for_timeout(300) or v.button("Sign and review (nothing is sent yet)", "#createPsbt")
            page.wait_for_timeout(1000)  # the detection is over: a request would have gone out by now
            test(f"{name}: Create with a legacy coin makes nothing and says why", again and v.dialogs == [("alert", "Nothing was created.\n\n" + TOLD)]
                 and v.asked == [] and not page.evaluate("() => window._fn.finalTxHex || window._fn.lastPsbt"), f"{again} {v.dialogs} {v.asked}")
            v.dialogs.clear()
            v.health = bridge("mainnet")
            page.click("#createPsbt")
            page.wait_for_timeout(800)
            test(f"{name}, then it answers: Create goes on with the bridge alone", bool(page.evaluate("() => window._fn.finalTxHex"))
                 and "GET tx/*/hex" in v.kinds() and v.elsewhere(own) == [] and not any("did not answer" in m for _, m in v.dialogs), f"{v.dialogs} {v.asked}")
            v.close()

            v = Visit(fault, url=url, quick=True)
            page = v.page
            v.silent()
            v.final()
            ready = v.button(ASK) and page.text_content("#broadcastResult") == NOT_SENT and 'btn-success' in page.get_attribute('#broadcastTx', 'class')
            page.click("#broadcastTx")
            page.wait_for_timeout(200)
            ready = ready and v.button(ASK) and page.text_content("#broadcastResult") == NOT_SENT
            page.wait_for_timeout(1000)
            test(f"{name}: Broadcast sends nothing, says why and what to do, and can be pressed again", ready
                 and v.dialogs == [("alert", TOLD_BROADCAST)] and v.asked == [], f"{ready} {v.dialogs} {v.asked}")
            v.dialogs.clear()
            v.health = bridge("mainnet")
            page.locator("#broadcastTx").scroll_into_view_if_needed()
            # Closing the message held the button back; clicks on a disabled button would prove nothing.
            page.wait_for_function("() => !document.getElementById('broadcastTx').disabled")
            box = page.locator("#broadcastTx").bounding_box()
            page.mouse.dblclick(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, delay=60)
            named = v.button("Send now via your node") and page.text_content("#broadcastResult") == ""
            page.wait_for_timeout(1000)
            test(f"{name}, then it answers: a double-click on it only asks the server", named and v.posts() == [] and v.dialogs == []
                 and v.detections() == 3, f"{named} {v.posts()} {v.dialogs} {v.detections()}")
            page.click("#broadcastTx")
            page.wait_for_timeout(400)
            test(f"{name}: the next click broadcasts, through the bridge", page.text_content("#broadcastResult").startswith("Broadcasted TXID:")
                 and [a for a in v.asked if a.startswith("POST")] == [f"POST {own}/tx"] and v.elsewhere(own) == [], f"{v.asked} {v.dialogs}")
            v.close()

    for button in ("#refreshFees", "#refreshLocktime"):
        v = Visit("down", quick=True)
        v.silent()
        v.health = bridge("mainnet")
        v.page.evaluate("(sel) => document.querySelector(sel).click()", button)
        v.page.wait_for_timeout(500)
        test(f"{button} asks the server again, then loads the fees and the height from it", v.shows()[0] == OURS
             and v.kinds() == {"GET v1/fees/recommended", "GET blocks/tip/height"} and v.elsewhere(site + "/api") == [], f"{v.shows()} {v.asked}")
        v.close()

    # The first try is lost, a later one is answered while the user is at work
    v = Visit("hold", quick=True)
    v.page.evaluate("() => { document.getElementById('backendUrl').value = 'http://127.0.0.1:9'; }")
    v.health = bridge("mainnet")
    v.fetch(v.new_key("p2wpkh")["address"])
    test("answered at a later try: the lookup that waited goes to the bridge, what was typed under Backend stays",
         v.page.evaluate(COUNT) == 1 and v.elsewhere(site + "/api") == [] and v.dialogs == [] and v.page.input_value("#backendUrl") == "http://127.0.0.1:9",
         f"{v.asked} {v.dialogs} {v.page.input_value('#backendUrl')}")
    v.close()

    # The late answer is for another network than the page shows: the user is asked, also on an empty page
    for accept in (True, False):
        v = Visit("down", quick=True)
        v.silent()
        v.health, v.accept = bridge("testnet4"), accept
        said = v.fetch(v.new_key("p2wpkh")["address"])
        v.page.wait_for_timeout(300)
        asked = len(v.dialogs) == 1 and v.dialogs[0][0] == "confirm" and "your node is on Testnet4. Switching networks will clear" in v.dialogs[0][1]
        asked = asked and "If you stay on Mainnet, it uses mempool.space." in v.dialogs[0][1]
        where = v.elsewhere(site + "/api" if accept else PUBLIC["mainnet"])
        looked_up = "GET address/*/utxo" in v.kinds()
        test(f"a late bridge for testnet4, {'accepted' if accept else 'declined'}: asked first, then the page does what was answered",
             asked and where == [] and v.page.input_value("#network") == ("testnet" if accept else "mainnet")
             and (said.startswith("Search cancelled") if accept else said == PUBLIC_NOW) and v.page.evaluate(COUNT) == 0 and not looked_up,
             f"{v.dialogs} {where} {said} {v.asked}")
        if not accept:
            v.page.click("#fetchUtxosBtn")
            v.page.wait_for_timeout(500)
            test("declined: the next click looks it up, at mempool.space", v.page.evaluate(COUNT) == 1 and len(v.dialogs) == 1
                 and v.elsewhere(PUBLIC["mainnet"]) == [], f"{v.asked} {v.dialogs}")
        v.close()
    # The late answer is a 404: a plain web server. What was clicked before that was known is not released to mempool.space
    for start in ("down", "hold"):  # silent already, or still being asked
        for what in ("address", "wif", "xpub", "Create"):
            v = Visit(start, quick=True)
            page = v.page
            if start == "down":
                v.silent()
                v.health = "hold"
            coin = v.new_key("p2pkh" if what == "Create" else "p2wpkh")
            if what == "xpub":
                page.evaluate("(z) => { const F = window._fn; F.openHdImport(z); F.hdState.selected.add('0/0'); F.hdRenderList(); }", ZPUB)
                page.click("#hdImportGo")
            elif what == "Create":
                page.evaluate("() => { document.getElementById('utxoContainer').innerHTML = ''; T.addRow(K, true); }")
                v.form()
                page.click("#createPsbt")
            else:
                page.fill("#fetchAddress", coin[what])
                page.click("#fetchUtxosBtn")
            v.health = None  # not before the click, or it could be known by then
            page.wait_for_function("() => window._fn.networkDetected", timeout=5000)
            page.wait_for_timeout(1000)
            sel = "#hdImportStatus" if what == "xpub" else "#fetchStatus"
            said = v.dialogs[0][1] if what == "Create" and v.dialogs else page.text_content(sel)
            wants = {"wif": "This network uses mempool.space. Enter the key again to go on.", "Create": "Nothing was created.\n\n" + PUBLIC_NOW}
            test(f"a late 404, asked {'by the click' if start == 'down' else 'since the load'}, {what}: nothing is looked up, the page says that the network uses mempool.space",
                 said == wants.get(what, PUBLIC_NOW) and len(v.dialogs) == (what == "Create") and page.input_value("#network") == "mainnet"
                 and v.kinds() == {"GET v1/fees/recommended", "GET blocks/tip/height"}, f"{said} {v.asked} {v.dialogs}")
            v.dialogs.clear()
            if what == "wif":
                page.fill("#fetchAddress", coin["wif"])
            page.click({"xpub": "#hdImportGo", "Create": "#createPsbt"}.get(what, "#fetchUtxosBtn"))
            page.wait_for_timeout(800)
            done = bool(page.evaluate("() => window._fn.finalTxHex")) if what == "Create" else page.evaluate(COUNT) == 1 or what == "xpub"
            asked = [m for _, m in v.dialogs if not m.startswith("The fee rate is 90 sat/vB")]  # the current rates are known by now
            test(f"{what}: the next click goes on, at mempool.space", done and v.elsewhere(PUBLIC["mainnet"]) == []
                 and ("GET tx/*/hex" if what == "Create" else "GET address/*/utxo") in v.kinds() and asked == [], f"{v.asked} {v.dialogs}")
            v.close()

    # A late answer while nobody clicked
    v = Visit("hold", quick=True)
    v.health = None
    v.detected()
    v.page.wait_for_timeout(500)
    test("a late 404 at load, without a click: only the fees and the height, for the network shown", v.dialogs == [] and v.shows()[0] == "mempool.space (default)"
         and v.kinds() == {"GET v1/fees/recommended", "GET blocks/tip/height"} and v.elsewhere(PUBLIC["mainnet"]) == [], f"{v.asked} {v.shows()} {v.dialogs}")
    v.close()
    v = Visit("hold", quick=True)
    v.health = bridge("mainnet")
    v.detected()
    test("a late bridge at load, for the network shown: used without a question", v.dialogs == [] and v.shows()[0] == OURS and v.elsewhere(site + "/api") == []
         and v.asked != [], f"{v.asked} {v.shows()} {v.dialogs}")
    v.close()

    # Which answers leave it open
    for status in (401, 403, 407, 408, 410, 425, 429, 503):
        v = Visit(status, quick=True)
        v.silent()
        v.page.wait_for_timeout(500)
        test(f"/api/health {status}: no answer, asked three times, nothing goes out", v.shows()[:2] == [SILENT, ASK]
             and v.page.evaluate("() => LIMITS") == [2000, 5000, 8000] and v.asked == [], f"{v.shows()} {v.asked}")
        v.close()

    # An error in the page before the verdict
    v = Visit("down", quick=True, broken=True)
    stuck = v.silent() and v.shows()[:2] == [SILENT, ASK] and v.page.evaluate("() => LIMITS") == [2000] and v.asked == []
    v.health = bridge("mainnet")
    said = v.fetch(v.new_key("p2wpkh")["address"])
    test("an error during the detection: silent, and the next click asks again", stuck and said.startswith("Added 1") and v.elsewhere(site + "/api") == [], f"{stuck} {said} {v.asked}")
    v.close()

    # Broadcast: the button never changes where it sends to under a click
    v = Visit("down", quick=True)
    v.silent()
    v.final()
    ready = v.button(ASK)
    v.page.fill("#backendUrl", OWN)
    v.click_when("Send now via your node")
    v.page.click("#backendApply")
    named = v.button("Send now via your node")
    v.page.wait_for_timeout(1000)
    test("silent, then a Backend applied: a click in that moment sends nothing", ready and named and v.page.evaluate("() => CLICKED") == "disabled" and v.posts() == []
         and v.dialogs == [] and v.page.text_content("#broadcastResult") == "" and v.backend_status().startswith("Connected."),
         f"{v.page.evaluate('() => CLICKED')} {v.posts()} {v.dialogs} {v.backend_status()}")
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(500)
    sent = v.page.text_content("#broadcastResult")
    test("the click after the hold sends it once, to the Backend", v.posts() == [f"POST {OWN}/tx"] and sent.startswith("Broadcasted TXID:"), f"{v.posts()} {sent}")
    v.page.click("#backendResetBtn")
    test("that Backend removed: the TXID stays, and the page says what is missing", v.button(ASK) and v.page.text_content("#broadcastResult") == sent
         and v.backend_status() == "Removed. " + TOLD_HERE, f"{v.shows()} {v.backend_status()}")
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(1500)
    test("asked again without an answer: the TXID still stays", v.page.text_content("#broadcastResult") == sent and len(v.posts()) == 1 and v.detections() == 2, f"{v.posts()} {v.dialogs}")
    v.close()
    for words in ("Broadcast REJECTED (HTTP 400):\nmin relay fee not met", "TXID:\nab\n\nThis transaction may or may not have been broadcast"):
        v = Visit("down", quick=True)
        v.silent()
        v.page.evaluate("(t) => { document.getElementById('broadcastResult').innerText = t; }", words)
        was = v.page.text_content("#broadcastResult")
        v.final()
        v.button(ASK)
        test(f"silent: an earlier message stays ({words[:14]!r})", v.page.text_content("#broadcastResult") == was, v.page.text_content("#broadcastResult"))
        v.close()
    v = Visit(None, {"mainnet": OWN})  # the page moves to testnet4, a plain web server
    v.page.select_option("#network", "mainnet")
    v.final()
    ready = v.button("Send now via your node")
    v.click_when("Send now via mempool.space")
    v.page.click("#backendResetBtn")
    v.page.wait_for_timeout(1000)
    test("a Backend removed on a page without a node: a click in that moment does not send to mempool.space", ready and v.page.evaluate("() => CLICKED") == "disabled"
         and v.posts() == [] and v.button("Send now via mempool.space"), f"{ready} {v.page.evaluate('() => CLICKED')} {v.posts()}")
    v.close()

    v = Visit("down", quick=True)
    v.silent()
    v.final()
    v.button(ASK)
    v.page.locator("#broadcastTx").scroll_into_view_if_needed()
    box = v.page.locator("#broadcastTx").bounding_box()
    v.page.mouse.dblclick(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, delay=60)
    v.page.wait_for_timeout(300)
    v.button(ASK)
    v.page.wait_for_timeout(1000)
    test("a double-click on it, and no answer again: one detection, one message, nothing sent", v.detections() == 2 and len(v.dialogs) == 1 and v.asked == [],
         f"{v.detections()} {v.dialogs} {v.asked}")
    v.close()

    # The page moves on while something waits
    for how in ("a network change", "resetAll()"):
        for what in ("Fetch", "WIF", "Create", "Broadcast"):
            v = Visit("down", quick=True)
            page = v.page
            v.silent()
            if what == "Broadcast":
                v.final()
                v.button(ASK)
            coin = v.new_key("p2pkh" if what == "Create" else "p2wpkh")
            if what == "Create":
                page.evaluate("() => { document.getElementById('utxoContainer').innerHTML = ''; T.addRow(K, true); }")
                v.form()
            elif what != "Broadcast":
                page.fill("#fetchAddress", coin["wif" if what == "WIF" else "address"])
            v.dialogs.clear()
            v.health = "hold"
            page.click({"Create": "#createPsbt", "Broadcast": "#broadcastTx"}.get(what, "#fetchUtxosBtn"))
            page.wait_for_timeout(50)
            v.health = bridge("mainnet")  # for the next try
            waited = page.evaluate("() => !window._fn.networkDetected")
            if how == "resetAll()":
                page.evaluate("() => window._fn.resetAll()")
            else:
                v.page.select_option("#network", "regtest")
            page.wait_for_function("() => window._fn.networkDetected", timeout=5000)
            page.wait_for_timeout(1000)
            told = [m for _, m in v.dialogs if "Switching networks" not in m]
            test(f"{how} while {what} waits: it does nothing more, and nothing is told as if it belonged to the new page", waited and told == []
                 and page.evaluate(COUNT) == 0 and v.posts() == [] and v.kinds() <= {"GET v1/fees/recommended", "GET blocks/tip/height"}
                 and v.elsewhere(site + "/api") == [] and not page.evaluate("() => window._fn.finalTxHex || window._fn.lastPsbt")
                 and page.text_content("#fetchStatus")[:16] == ("Search cancelled" if what in ("Fetch", "WIF") else ""),
                 f"{waited} {v.dialogs} {v.asked} {page.text_content('#fetchStatus')}")
            v.close()

    # A Backend removed while Create looks previous transactions up
    v = Visit("down", {"mainnet": OWN}, quick=True)
    v.page.wait_for_timeout(1000)
    v.page.evaluate("() => { document.getElementById('utxoContainer').innerHTML = ''; }")
    for _ in range(8):
        v.txs[v.new_key("p2pkh")["txid"]] = "hold"
        v.page.evaluate("() => T.addRow(K, true)")
    v.form()
    v.dialogs.clear()
    v.page.click("#createPsbt")
    v.page.wait_for_timeout(500)
    held = len(v.held)
    v.page.click("#backendResetBtn")
    v.asked.clear()
    while v.held:
        v.held.pop().abort()
    again = v.button("Sign and review (nothing is sent yet)", "#createPsbt")
    v.page.wait_for_timeout(1000)
    test("a Backend removed while Create looks transactions up: no other is asked, nothing is created, and the page says why", held == 6 and again and v.asked == []
         and v.dialogs == [("alert", CHANGED)] and not v.page.evaluate("() => window._fn.finalTxHex || window._fn.lastPsbt"), f"{held} {again} {v.asked} {v.dialogs}")
    test("nothing decided: there is no base URL to use by mistake", v.page.evaluate(
        "() => { try { return window._fn.getMempoolBaseUrl(); } catch (e) { return [e.message, e.final, e.noServer]; } }") == [TOLD, True, True])
    v.close()

    # The Backend section does not open by itself: that would move the page
    v = Visit("hold")
    page = v.page
    page.click("#backendToggle")  # the test mode opens it
    closed = not page.is_visible("#backendBody")
    v.health = "down"
    v.held.pop().abort()
    v.silent()
    test("silent: the Backend section stays closed, its line says it", closed and not page.is_visible("#backendBody") and v.shows()[0] == SILENT)
    page.click("#backendToggle")
    test("opened by the user, it says what to do", page.is_visible("#backendBody") and v.backend_status() == TOLD_HERE, v.backend_status())
    v.close()

    # Another tab changes the Backend while a final transaction is shown
    OWN2, NODE = "http://127.0.0.1:7/api", "Send now via your node"
    for where, health, default in (("silent localhost page", "down", ASK), ("page with the public default", None, "Send now via mempool.space")):
        for what, saved, new in (("applies a Backend", None, OWN), ("removes the Backend", OWN, None), ("applies another URL, same label", OWN, OWN2)):
            for heard in (True, False):
                v = Visit(health, {"mainnet": saved} if saved else None, quick=health == "down")
                page = v.page
                if health is None:
                    page.select_option("#network", "mainnet")
                elif saved:
                    page.wait_for_timeout(1000)  # silent by now, behind the Backend
                else:
                    v.silent()
                v.final()
                ready = v.button(NODE if saved else default)
                if heard:  # a click in the very moment the page hears of it
                    page.evaluate("""() => { window.CLICKED = null; window.addEventListener('storage', () => { if (CLICKED) return;
                      const b = document.getElementById('broadcastTx'); CLICKED = b.disabled ? 'disabled' : 'enabled'; b.click(); }); }""")
                else:
                    v.deaf()
                v.other_tab(new)
                if heard:
                    try:
                        page.wait_for_function("() => CLICKED", timeout=5000)
                    except PlaywrightTimeoutError:
                        pass  # the check reports it
                    first = page.evaluate("() => CLICKED") == "disabled"
                else:
                    page.wait_for_timeout(300)
                    first = page.is_enabled("#broadcastTx") and page.text_content("#broadcastTx") == (NODE if saved else default)
                    page.click("#broadcastTx")
                    first = first and page.is_disabled("#broadcastTx")
                named = v.button(NODE if new else default)
                page.wait_for_timeout(300)
                name = f"{where}, another tab {what}{'' if heard else ', not heard of yet'}"
                test(f"{name}: the first click sends nothing, the button waits again", ready and first and named and v.posts() == []
                     and v.dialogs == [] and v.detections() == 1, f"{ready} {first} {named} {v.posts()} {v.dialogs}")
                page.click("#broadcastTx")
                page.wait_for_timeout(1000)
                to = new or (None if health == "down" else PUBLIC["mainnet"])
                test(f"{name}: the next click {'sends it there' if to else 'only asks'}", v.posts() == ([f"POST {to}/tx"] if to else [])
                     and (bool(to) or v.dialogs == [("alert", TOLD_BROADCAST)]), f"{v.posts()} {v.dialogs}")
                v.close()

    def goes_on_question(v):
        """The Backend is removed while a question is open, and this page does not hear of it. Then yes."""
        def handler(d):
            v.dialogs.append((d.type, d.message))
            if d.type == "confirm":
                v.page.evaluate("() => localStorage.removeItem('dustpan.backend.mainnet')")
            d.accept()
        on_dialog(v.page, handler)
        v.page.evaluate("() => { window._fn.addOutput(null, T.key('p2wpkh').address, 1000); }")
        v.dialogs.clear()

    # The same while a question is open
    v = Visit(None, {"mainnet": OWN})
    v.page.select_option("#network", "mainnet")
    v.fetch(v.new_key("p2wpkh")["wif"])
    v.form()
    v.page.click("#createPsbt")
    v.page.wait_for_function("() => window._fn.finalTxHex", timeout=10000)
    ready = v.button(NODE)
    goes_on_question(v)
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(1000)
    test("the Backend goes while Broadcast asks a question: nothing is sent, the button names the new destination",
         ready and [t for t, _ in v.dialogs] == ["confirm", "alert"] and v.posts() == [] and v.button("Send now via mempool.space"), f"{ready} {v.posts()} {v.shows()}")
    MOVED = ("alert", "Not sent: the server under Backend changed while the question was open. Check the page, then try again.")
    test("and the page says so, once", v.dialogs[1:] == [MOVED] and v.page.text_content("#broadcastResult") == "",
         f"{v.dialogs} {v.page.text_content('#broadcastResult')}")
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(1000)
    test("the next click sends it there", v.posts() == [f"POST {PUBLIC['mainnet']}/tx"]
         and v.page.text_content("#broadcastResult").startswith("Broadcasted TXID:"), f"{v.posts()} {v.page.text_content('#broadcastResult')}")
    v.close()

    # The same after a send whose outcome is unknown: that message stays
    v = Visit(None, {"mainnet": OWN})
    v.page.select_option("#network", "mainnet")
    v.page.route("**/api/tx", lambda rt: rt.fulfill(status=502, headers={"Access-Control-Allow-Origin": "*"}, body="bad gateway"))
    v.fetch(v.new_key("p2wpkh")["wif"])
    v.form()
    v.page.click("#createPsbt")
    v.page.wait_for_function("() => window._fn.finalTxHex", timeout=10000)
    v.button(NODE)
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(500)
    unknown = v.page.text_content("#broadcastResult")
    ready = v.button(NODE)
    goes_on_question(v)
    v.page.click("#broadcastTx")
    v.page.wait_for_timeout(1000)
    test("the same after a send with an unknown outcome: that message stays", ready and "its outcome is unknown" in unknown
         and [t for t, _ in v.dialogs] == ["confirm", "alert"] and v.dialogs[1] == MOVED and v.posts() == [] and v.button("Send now via mempool.space") and v.page.text_content("#broadcastResult") == unknown,
         f"{ready} {unknown[:80]} / {v.page.text_content('#broadcastResult')[:80]}")
    test("and the dialog does not claim that nothing was sent: the earlier send may have arrived",
         len(v.dialogs) == 2 and "nothing was sent" not in v.dialogs[1][1].lower(), f"{v.dialogs}")
    v.close()

    CORS = {"Access-Control-Allow-Origin": "*"}

    def own_mainnet():
        """A page with no server of its own, on mainnet with a saved Backend."""
        v = Visit(None, {"mainnet": OWN})
        v.page.select_option("#network", "mainnet")
        v.page.wait_for_timeout(300)
        return v

    def apply_here(page, backend):
        page.fill("#backendUrl", backend)
        page.click("#backendApply")
        page.wait_for_function("() => /^Connected/.test(document.getElementById('backendStatus').textContent)", timeout=10000)

    def until(page, js, wanted):
        """Waits for this value: another tab's change can take a while to arrive. The checks report it if it never does."""
        try:
            page.wait_for_function(f"(wanted) => JSON.stringify(({js})()) === wanted", arg=json.dumps(wanted, separators=(",", ":")), timeout=8000)
        except PlaywrightTimeoutError:
            pass

    # The Backend changes and changes back while Create looks up: some txids were never
    # asked for, and with a Backend these coins would be signed without a question
    HOST = "() => document.getElementById('backendSummary').textContent"
    for what in ("in the page", "in another tab", "with no answer in between"):
        v = own_mainnet()
        page, prevs = v.page, {}
        for _ in range(8):
            k = v.new_key("p2wpkh")
            prevs[k["txid"]], v.txs[k["txid"]] = k["prev"], "hold"
            page.evaluate("() => T.addRow(K, true)")
        v.form()
        v.dialogs.clear()
        page.click("#createPsbt")
        page.wait_for_timeout(500)
        lookups, v.held = v.held, []
        v.txs.update(prevs)
        v.asked.clear()
        if what == "in another tab":
            tab = v.other_tab(OWN2)
        else:
            apply_here(page, OWN2)
        until(page, HOST, "127.0.0.1:7")
        away = page.evaluate(HOST)
        if what != "with no answer in between":
            for rt in lookups[:5]:
                rt.abort()
            page.wait_for_timeout(300)
        waits = page.is_disabled("#createPsbt")
        if what == "in another tab":
            apply_here(tab, OWN)
            tab.close()
        else:
            apply_here(page, OWN)
        until(page, HOST, "127.0.0.1:9")
        back = page.evaluate(HOST)
        for rt in lookups if what == "with no answer in between" else lookups[5:]:
            txid = rt.request.url.split("/tx/")[1].split("/")[0]
            rt.fulfill(status=200, content_type="text/plain", headers=CORS, body=prevs[txid])
        page.wait_for_timeout(1000)
        asked = [a for a in v.asked if "/tx/" in a]
        made = bool(page.evaluate("() => window._fn.finalTxHex || window._fn.lastPsbt"))
        setup = len(lookups) == 6 and waits and [away, back] == ["127.0.0.1:7", "127.0.0.1:9"]
        if what == "with no answer in between":
            test("control: a Backend changes and changes back, unnoticed: every txid is asked of the same server, Create goes on",
                 setup and made and len(asked) == 2 and v.elsewhere(OWN2) and [a for a in asked if not a.startswith(f"GET {OWN}/")] == []
                 and ("alert", CHANGED) not in v.dialogs, f"{setup} {made} {asked} {v.dialogs}")
            v.close()
            continue
        test(f"the Backend changes and changes back {what} while Create looks up: nothing is signed, the page says why",
             setup and not made and asked == [] and v.dialogs == [("alert", CHANGED)], f"{setup} {away} {back} {made} {asked} {v.dialogs}")
        v.asked.clear()
        v.dialogs.clear()
        page.click("#createPsbt")
        page.wait_for_timeout(1000)
        asked = [a for a in v.asked if "/tx/" in a]
        test(f"{what}: the next click asks for the seven that are missing, and goes on", bool(page.evaluate("() => window._fn.finalTxHex"))
             and len(set(asked)) == len(asked) == 7 and [a for a in asked if not a.startswith(f"GET {OWN}/")] == []
             and page.evaluate("(ids) => ids.every(id => window._fn.rawTxCache.has(id))", list(prevs)), f"{asked} {v.dialogs}")
        v.close()

    # An error in the lookups counts like a change: some coins may not have been asked for
    v = own_mainnet()
    page = v.page
    for _ in range(2):
        k = v.new_key("p2wpkh")
        v.txs[k["txid"]] = k["prev"]
        page.evaluate("() => T.addRow(K, true)")
    v.form()
    v.dialogs.clear()
    page.evaluate("""() => { const cache = window._fn.rawTxCache; T.countSigning(); T.signCalls = 0;
      cache.has = () => { delete cache.has; window.THREW = true; throw new Error('lookup'); }; }""")
    page.click("#createPsbt")
    page.wait_for_timeout(500)
    test("an error in Create's lookups: nothing is signed, and the page says so", page.evaluate("() => [window.THREW, T.signCalls, window._fn.finalTxHex]") == [True, 0, None]
         and v.dialogs == [("alert", CHANGED)], f"{v.dialogs}")
    page.click("#createPsbt")
    page.wait_for_timeout(1000)
    test("and the next click goes on", page.evaluate("() => [T.signCalls, !!window._fn.finalTxHex]") == [2, True] and v.dialogs.count(("alert", CHANGED)) == 1, f"{v.dialogs}")
    v.close()

    # Another tab changes the Backend: this one shows it and takes its fee rates
    FEES = """() => [document.querySelector('.fee-preset').textContent, document.getElementById('feeRate').value,
      document.getElementById('backendUrl').value, document.getElementById('backendSummary').textContent]"""
    v = own_mainnet()
    page = v.page
    v.fees = {OWN2: [10, 8, 5], PUBLIC["mainnet"]: [30, 20, 15]}
    before = page.evaluate(FEES)
    tab = v.other_tab(OWN2)
    until(page, FEES, ["Fast: 10", "5", OWN2, "127.0.0.1:7"])
    test("another tab applies a Backend: this tab has its fee rates, its address and its name", before == ["Fast: 3", "1", OWN, "127.0.0.1:9"]
         and page.evaluate(FEES) == ["Fast: 10", "5", OWN2, "127.0.0.1:7"], f"{before} {page.evaluate(FEES)}")
    page.fill("#feeRate", "7")
    page.fill("#backendUrl", "http://localhost:1")  # it has the focus now
    apply_here(tab, OWN)
    until(page, FEES, ["Fast: 3", "7", "http://localhost:1", "127.0.0.1:9"])
    test("a typed fee rate stays, and so does what is being typed in the Backend box", page.evaluate(FEES) == ["Fast: 3", "7", "http://localhost:1", "127.0.0.1:9"],
         f"{page.evaluate(FEES)}")
    page.focus("#feeRate")
    page.evaluate("() => { window.HEARD = []; window.addEventListener('storage', e => HEARD.push(e.key)); }")
    v.asked.clear()
    tab.evaluate("(url) => { localStorage.setItem('dustpan.backend.testnet', url); localStorage.setItem('other', '1'); }", OWN2)
    until(page, "() => HEARD", ["dustpan.backend.testnet", "other"])
    page.wait_for_timeout(300)
    test("a Backend for another network, or another key: nothing changes, nothing is asked", v.asked == [] and page.evaluate("() => HEARD.length") == 2
         and page.evaluate(FEES) == ["Fast: 3", "7", "http://localhost:1", "127.0.0.1:9"], f"{v.asked} {page.evaluate(FEES)}")
    tab.evaluate("() => localStorage.clear()")
    until(page, FEES, ["Fast: 30", "7", "", "mempool.space (default)"])
    test("another tab clears the storage: back to the default, with its fee rates", page.evaluate(FEES) == ["Fast: 30", "7", "", "mempool.space (default)"]
         and [a for a in v.asked if "fees" in a] == [f"GET {PUBLIC['mainnet']}/v1/fees/recommended"], f"{v.asked} {page.evaluate(FEES)}")
    page.evaluate("() => { window.__OFFLINE_BUILD__ = true; HEARD.length = 0; }")
    v.asked.clear()
    tab.evaluate("(url) => localStorage.setItem('dustpan.backend.mainnet', url)", OWN)
    until(page, "() => HEARD", ["dustpan.backend.mainnet"])
    page.wait_for_timeout(300)
    test("offline build: another tab changes nothing", page.evaluate("() => HEARD.length") == 1 and v.asked == []
         and page.evaluate(FEES) == ["Fast: 30", "7", "", "mempool.space (default)"], f"{v.asked} {page.evaluate(FEES)}")
    v.close()

    # The Backend changes during an import: the old server is asked for nothing more
    v = own_mainnet()
    page = v.page
    paths = page.evaluate("""(z) => { const F = window._fn; F.openHdImport(z);
      for (let i = 0; i < 7; i++) F.hdState.selected.add(`0/${i}`);
      F.hdRenderList(); return F.hdState.selected.size && [0, 1, 2, 3, 4, 5, 6].map(i => F.hdDerive('p2wpkh', 0, i).address); }""", ZPUB)
    coins = [{"txid": f"{i + 1:064x}", "vout": 0, "value": 50000} for i in range(7)]
    v.utxos = {address: "hold" for address in paths}
    v.asked.clear()
    page.click("#hdImportGo")
    page.wait_for_timeout(400)
    lookups, v.held = v.held, []
    page.evaluate("() => document.getElementById('backendResetBtn').click()")
    changed = page.evaluate(HOST) == "mempool.space (default)"
    for rt in lookups:  # 0/0 has a coin, 0/1 fails, the rest is empty
        n = paths.index(rt.request.url.split("/address/")[1].split("/")[0])
        if n == 1:
            rt.abort()
        else:
            rt.fulfill(status=200, content_type="application/json", headers=CORS, body=json.dumps([coins[0]] if n == 0 else []))
    page.wait_for_timeout(1500)
    said = page.text_content("#hdImportStatus")
    asked = [a for a in v.asked if "/address/" in a]
    test("the Backend changes during an import: no further address is asked for, not even again", len(lookups) == 5 and changed
         and len(asked) == 5 and v.held == [] and [a for a in asked if not a.startswith(f"GET {OWN}/")] == [], f"{len(lookups)} {changed} {asked}")
    test("what was found is added; the rest is not looked up, never empty, and the page says why", page.evaluate(COUNT) == 1
         and "Not looked up, because the server under Backend changed meanwhile: 0/5, 0/6. These may hold funds. Press Import again to look them up." in said
         and "Could not check: 0/1 (" in said and "No coins on: 0/2, 0/3, 0/4." in said, said)
    ticked = page.evaluate("() => [...window._fn.hdState.selected]")
    v.utxos = {address: [coins[i]] for i, address in enumerate(paths)}
    v.asked.clear()
    page.click("#hdImportGo")
    page.wait_for_timeout(1000)
    asked = [a for a in v.asked if "/address/" in a]
    test("the next Import asks the new server for exactly those", sorted(ticked) == ["0/1", "0/5", "0/6"] and page.evaluate(COUNT) == 4
         and sorted(asked) == sorted(f"GET {PUBLIC['mainnet']}/address/{paths[i]}/utxo" for i in (1, 5, 6)), f"{ticked} {asked}")
    v.close()

    v = own_mainnet()
    page = v.page
    k = v.new_key("p2wpkh")
    v.utxos[k["address"]], found = "hold", v.utxos[k["address"]]
    v.asked.clear()
    page.fill("#fetchAddress", k["wif"])
    page.click("#fetchUtxosBtn")
    page.wait_for_timeout(300)
    lookups, v.held = v.held, []
    page.evaluate("() => document.getElementById('backendResetBtn').click()")
    changed = page.evaluate(HOST) == "mempool.space (default)"
    for rt in lookups:
        rt.fulfill(status=200, content_type="application/json", headers=CORS, body=json.dumps(found))
    page.wait_for_timeout(500)
    said, asked = page.text_content("#fetchStatus"), [a for a in v.asked if "/address/" in a]
    test("the Backend changes while a key is looked up: its second address is asked of nobody, nothing is added", len(lookups) == 1 and changed
         and asked == [f"GET {OWN}/address/{k['address']}/utxo"] and page.evaluate(COUNT) == 0, f"{len(lookups)} {changed} {len(asked)}")
    test("the page says why, and the key is nowhere on it", said == "This key's Taproot address was not looked up, because the server under Backend "
         "changed meanwhile. Nothing was added. Enter the key again and press \"Find coins\"." and page.evaluate(
             "(wif) => !document.documentElement.outerHTML.includes(wif) && ![...document.querySelectorAll('input, textarea')].some(e => e.value.includes(wif))",
             k["wif"]), said)
    v.close()

    # The Backend changes while Create looks up, and by the time the lookups end the new one could be asked
    for what in ("removed, then a late 404", "removed in another tab, then a late 404", "replaced"):
        v = Visit("down", {"mainnet": OWN}, quick=True)
        page = v.page
        page.wait_for_timeout(1000)
        page.evaluate("() => { document.getElementById('utxoContainer').innerHTML = ''; }")
        prevs = {}
        for _ in range(8):
            k = v.new_key("p2pkh")
            prevs[k["txid"]], v.txs[k["txid"]] = k["prev"], "hold"
            page.evaluate("() => T.addRow(K, true)")
        v.form()
        v.dialogs.clear()
        page.click("#createPsbt")
        page.wait_for_timeout(500)
        lookups, held = v.held, len(v.held)
        v.held = []
        if what == "replaced":
            page.fill("#backendUrl", OWN2)
            page.click("#backendApply")
            page.wait_for_timeout(500)
            moved = v.backend_status().startswith("Connected.")
        else:
            if "tab" in what:
                v.deaf()
                v.other_tab(None).close()
            else:
                page.click("#backendResetBtn")
            v.health = None
            page.click("#refreshFees")
            page.wait_for_function("() => window._fn.networkDetected", timeout=5000)
            moved = v.shows()[0] == "mempool.space (default)"
        v.asked.clear()
        for rt in lookups:
            rt.abort()
        again = v.button("Sign and review (nothing is sent yet)", "#createPsbt")
        page.wait_for_timeout(1000)
        test(f"the Backend is {what} while Create looks up: no txid is asked of the new server, nothing is created, the page says why",
             held == 6 and moved and again and [a for a in v.asked if "/tx/" in a] == [] and v.dialogs == [("alert", CHANGED)]
             and not page.evaluate("() => window._fn.finalTxHex || window._fn.lastPsbt"), f"{held} {moved} {again} {v.asked} {v.dialogs}")
        v.txs.update(prevs)
        v.dialogs.clear()
        page.click("#createPsbt")
        page.wait_for_timeout(1000)
        to = OWN2 if what == "replaced" else PUBLIC["mainnet"]
        test(f"{what}: the next click goes on, with the new server alone", bool(page.evaluate("() => window._fn.finalTxHex"))
             and len([a for a in v.asked if "/tx/" in a]) == 8 and v.elsewhere(to) == [], f"{v.asked} {v.dialogs}")
        v.close()

    # A fetch looks its transactions up where it found the coins, or nowhere
    for what in ("an address", "an xpub's nested SegWit address"):
        v = Visit("down", {"mainnet": OWN}, quick=True)
        page = v.page
        page.wait_for_timeout(1000)
        coin = v.new_key("p2pkh")
        address, found = coin["address"], v.utxos[coin["address"]]
        if what != "an address":
            address = page.evaluate("""(z) => { const F = window._fn; F.openHdImport(z); F.hdState.type = 'p2sh-p2wpkh'; F.hdState.selected.add('0/0');
              F.hdRenderList(); return F.hdDerive('p2sh-p2wpkh', 0, 0).address; }""", ZPUB)
        v.utxos[address] = "hold"
        if what == "an address":
            page.fill("#fetchAddress", address)
            page.click("#fetchUtxosBtn")
        else:
            page.click("#hdImportGo")
        page.wait_for_timeout(300)
        lookups, v.held = v.held, []
        v.health = None
        page.evaluate("() => { document.getElementById('backendResetBtn').click(); document.getElementById('refreshFees').click(); }")
        page.wait_for_function("() => window._fn.networkDetected", timeout=5000)
        for rt in lookups:
            rt.fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"}, body=json.dumps(found))
        page.wait_for_timeout(800)
        test(f"the Backend is removed while {what} is looked up: the coin is added, its txid is asked of nobody", len(lookups) == 1
             and v.shows()[0] == "mempool.space (default)" and page.evaluate(COUNT) == 1 and [a for a in v.asked if "/tx/" in a] == [], f"{len(lookups)} {v.asked}")
        v.close()

    # A Backend is the user's own choice: it works whether or not the server ever answers
    for where, url in (("localhost", base), ("IP address", IP)):
        for fault in ("hold", "down"):
            quick = fault == "down"
            v = Visit(fault, {"mainnet": OWN}, url=url, quick=quick)
            if quick:
                v.page.wait_for_timeout(500)
            v.page.evaluate(SIGNING_HELPERS_JS)
            loaded = v.kinds()
            did = v.sweep()
            test(f"{where}, /api/health {fault}, a saved Backend: everything works, with it alone", did == SWEPT + [0] and v.kinds() == ALL and v.elsewhere(OWN) == []
                 and loaded == {"GET v1/fees/recommended", "GET blocks/tip/height"} and v.shows() == ["127.0.0.1:9", "Send now via your node", 15000]
                 and v.page.input_value("#backendUrl") == OWN, f"{did} {loaded} {v.elsewhere(OWN)[:5]} {v.shows()} {v.dialogs}")
            v.close()
            v = Visit(fault, url=url, quick=quick)
            if quick:
                v.silent()
            v.page.evaluate(SIGNING_HELPERS_JS)
            if not quick:  # a lookup that waits already
                v.page.fill("#fetchAddress", v.new_key("p2wpkh")["address"])
                v.page.click("#fetchUtxosBtn")
                v.page.wait_for_timeout(200)
            before = list(v.asked)
            v.page.fill("#backendUrl", OWN)
            v.page.click("#backendApply")
            v.page.wait_for_timeout(700)
            goes_on = quick or v.page.evaluate(COUNT) == 1
            v.page.evaluate("() => window._fn.resetAll()")
            did = v.sweep()
            test(f"{where}, /api/health {fault}, a Backend applied now: the same, also for what was waiting", before == [] and goes_on and did == SWEPT + [0]
                 and v.kinds() == ALL and v.elsewhere(OWN) == [], f"{before} {goes_on} {did} {v.elsewhere(OWN)[:5]} {v.dialogs}")
            v.page.wait_for_timeout(300)  # the fees after the reset
            had, _ = "--" not in v.page.text_content(".fee-preset"), v.asked.clear()
            v.page.click("#backendResetBtn")
            v.page.evaluate("() => { window._fn.fetchTipHeight(); }")
            v.page.wait_for_timeout(300)
            test(f"{where}, /api/health {fault}: that Backend removed: nothing is asked again, its fees are gone", had and v.asked == []
                 and v.backend_status() == ("Removed. " + TOLD_HERE if quick else "Removed.") and "--" in v.page.text_content(".fee-preset")
                 and v.shows()[1] == (ASK if quick else "Looking for your node…"), f"{v.asked} {v.shows()}")
            v.close()
    v = Visit("hold", {"mainnet": site + "/api"})
    test("this page's own /api saved as the Backend, before it is known: given a scan's time", v.shows()[2] == 600000, f"{v.shows()}")
    v.close()

    for what, health in (("a page instead of the health document", "<html>hello</html>"), ("a JSON null", "null"),
                         ("mode static", {"status": "ok", "mode": "static", "regtest": False}), ("404", None)):
        v = Visit(health)
        did = v.sweep()
        test(f"control: {what} is an answer: a plain web server, asked once, testnet4 at mempool.space", did == SWEPT + [1] and v.elsewhere(PUBLIC["testnet"]) == []
             and v.page.evaluate("() => LIMITS") == [2000] and v.page.input_value("#network") == "testnet", f"{did} {v.elsewhere(PUBLIC['testnet'])[:5]}")
        v.close()

    # ----------------------------------------------------------
    section("Backend D. The server's answer comes while a question of the page is open")
    # ----------------------------------------------------------
    FOREIGN = """() => { window.K = T.key('p2wpkh'); T.form([[K, true]]); T.upload(T.psbt(K)); window._fn.showCard('cardBroadcast');
      document.getElementById('combineSection').style.display = ''; T.countSigning(); T.signCalls = 0; }"""
    OPEN = "() => document.getElementById('pageDialog').open && document.getElementById('dialogText').textContent"
    NO_LIMIT = """() => { const limit = AbortSignal.timeout;
      AbortSignal.timeout = ms => [2000, 5000, 8000].includes(ms) ? new AbortController().signal : limit(ms); }"""

    def left_open(v):
        """The test answers the dialogs of this page from now on."""
        on_dialog(v.page, lambda d: v.dialogs.append((d.type, d.message)))

    def let_answer(v, health):
        for _ in range(100):
            if v.held:
                break
            v.page.wait_for_timeout(50)
        v.health = health
        v.fulfil_health(v.held.pop())
        v.page.wait_for_timeout(400)

    for start in ("hold", "down"):  # still being asked, or silent already
        v = Visit(start, quick=start == "down")
        page = v.page
        if start == "down":
            v.silent()
            page.evaluate(NO_LIMIT)
            v.health = "hold"
        else:
            page.evaluate(SIGNING_HELPERS_JS)
        left_open(v)
        page.evaluate(FOREIGN)
        # No fee rate yet, so the first rates that arrive fill it in
        page.evaluate("""() => { const k = T.key('p2wpkh'); window._fn.finalTxHex = T.finalHex(T.sign(T.psbt(k), 0, k, 1)); T.signCalls = 0;
          window._fn.showCard('cardBroadcast'); document.getElementById('feeRate').value = ''; }""")
        said = page.text_content("#broadcastResult")
        page.click("#combinePsbt")
        asks = page.evaluate(OPEN)
        page.evaluate("() => document.getElementById('refreshFees').click()")
        let_answer(v, bridge("mainnet"))
        moved = page.text_content("#broadcastResult")
        page.click("#dialogYes")
        page.wait_for_timeout(400)
        test(f"{start}: Combine asks before the server is known; its answer and the fee rates change nothing, and the yes signs once",
             bool(asks) and "not built in this session" in asks and ("did not answer" in said) == (start == "down") and moved == ""
             and page.evaluate("() => T.signCalls") == 1 and len(v.dialogs) == 1 and "GET v1/fees/recommended" in v.kinds() and v.posts() == []
             and page.input_value("#feeRate") == "1",
             f"{asks} {said!r} {moved!r} {page.evaluate('() => T.signCalls')} {v.dialogs} {v.kinds()}")
        v.close()

    # The Backend is removed (in another tab) while Broadcast asks: the page no longer knows where it would send to
    v = Visit("down", {"mainnet": OWN}, quick=True)
    page = v.page
    page.wait_for_timeout(1500)
    page.evaluate("() => { T.form([[T.key('p2wpkh'), true]]); return document.getElementById('createPsbt').onclick(); }")
    page.evaluate("() => { document.querySelector('.output-value').value = '70000'; }")
    left_open(v)
    page.click("#broadcastTx")
    asks = page.evaluate(OPEN)
    page.evaluate("() => { localStorage.removeItem('dustpan.backend.mainnet'); }")
    page.click("#dialogYes")
    page.wait_for_timeout(300)
    said = page.evaluate(OPEN)
    test("the Backend goes away while Broadcast asks: nothing is sent, and the page says so",
         bool(asks) and v.posts() == [] and str(said).startswith("Not sent: the server under Backend changed"), f"{asks} {said} {v.posts()} {v.dialogs}")
    v.close()

    # The late question names the network that a no keeps, even if the dropdown shows another one by then
    v = Visit("down", quick=True)
    page = v.page
    v.silent()
    page.evaluate(NO_LIMIT)
    v.health = "hold"
    left_open(v)
    page.evaluate("() => { document.getElementById('fetchAddress').value = T.key('p2wpkh').address; document.getElementById('fetchUtxosBtn').click(); }")
    page.evaluate("() => { document.getElementById('network').value = 'regtest'; }")  # as a browser that restores a form would
    let_answer(v, bridge("testnet4"))
    LABEL = "() => [document.getElementById('dialogNo').textContent, document.getElementById('network').selectedOptions[0].text]"
    said, shown = page.evaluate(OPEN), page.evaluate(LABEL)
    page.click("#dialogNo")
    page.wait_for_timeout(300)
    test("late answer, the dropdown moved without a word: question, button and dropdown name the network that a no keeps",
         "your node is on Testnet4" in str(said) and "If you stay on Mainnet, it uses mempool.space." in str(said)
         and shown == ["Stay on Mainnet", "Mainnet"] and page.evaluate(LABEL)[1] == "Mainnet" and len(v.dialogs) == 1, f"{said} {shown} {v.dialogs}")
    v.close()

    # A late answer for another network, with a question open and a lookup waiting
    for stay in (True, False):
        v = Visit("down", quick=True)
        page = v.page
        v.silent()
        page.evaluate(NO_LIMIT)
        v.health = "hold"
        left_open(v)
        coin = v.new_key("p2wpkh")
        page.evaluate(FOREIGN)
        page.evaluate("(a) => { document.getElementById('fetchAddress').value = a; document.getElementById('fetchUtxosBtn').click(); }", coin["address"])
        page.click("#combinePsbt")
        first = page.evaluate(OPEN)
        let_answer(v, bridge("testnet4"))
        one = [page.evaluate(OPEN) == first, len(v.dialogs), list(v.asked)]
        page.click("#dialogNo")
        page.wait_for_timeout(400)
        second = page.evaluate(OPEN)
        two = ["your node is on Testnet4" in str(second), list(v.asked), page.evaluate("() => T.signCalls")]
        buttons = page.evaluate("() => ['dialogYes', 'dialogNo'].map(id => document.getElementById(id).textContent)")
        third = None
        if stay:
            # Combine says that it was cancelled: a message that waits its turn
            page.click("#dialogNo")
        else:
            page.click("#dialogYes")
        page.wait_for_timeout(400)
        third = page.evaluate(OPEN)
        test(f"late answer behind an open question, {'declined' if stay else 'accepted'}: one after the other, none is lost, and nobody is asked anything meanwhile",
             bool(first) and one == [True, 1, []] and two == [True, [], 0] and buttons == ["Switch to Testnet4 and clear", "Stay on Mainnet"]
             and "Combine cancelled" in str(third), f"{first} {one} {second} {two} {buttons} {third} {v.dialogs}")
        page.click("#dialogNo")
        page.wait_for_timeout(300)
        status = page.text_content("#fetchStatus")
        where = PUBLIC["mainnet"] if stay else site + "/api"
        test("and then the lookup that waited is not released to mempool.space", "GET address/*/utxo" not in v.kinds() and v.elsewhere(where) == []
             and page.input_value("#network") == ("mainnet" if stay else "testnet") and (status == PUBLIC_NOW if stay else status.startswith("Search cancelled")),
             f"{v.asked} {status}")
        v.close()



def click_sections(browser, base):
    """Clicks made while the page was busy, Safari's JSON errors, an https page and a local node."""
    cors = {"Access-Control-Allow-Origin": "*"}
    posts, dialogs, asked = [], [], []
    utxo = {"answer": (200, "[]")}
    probe = {"answer": None}  # None: no answer
    root, secure = base.rsplit("/", 1)[0], "https://dustpan.test"

    def route(rt, req):
        url = req.url
        if url.startswith(secure):  # the same files on an https:// page
            return rt.fulfill(response=rt.fetch(url=root + url[len(secure):]))
        if req.method == "POST" and url.endswith("/tx"):
            posts.append(req.post_data)
            return rt.fulfill(status=200, content_type="text/plain", headers=cors, body=txid_of(req.post_data))
        if url.startswith(("http://127.0.0.1:9/", "http://localhost:9/", "https://localhost:9/")):
            if probe["answer"] is None:
                return rt.abort()
            return rt.fulfill(status=probe["answer"][0], content_type="text/plain", headers=cors, body=probe["answer"][1])
        if url.endswith("/blocks/tip/height"):
            return rt.fulfill(status=200, content_type="text/plain", body="900000", headers=cors)
        if "/address/" in url:
            asked.append(url)
            return rt.fulfill(status=utxo["answer"][0], content_type="application/json", headers=cors, body=utxo["answer"][1])
        if url.startswith((root, "data:", "blob:")):
            return rt.continue_()
        return rt.abort()

    def open_page(url=base):
        page = browser.new_context().new_page()
        page.add_init_script("window.__TEST_MODE__ = true;")
        on_dialog(page, lambda d: (dialogs.append(d.message), d.accept()))
        page.route("**/*", route)
        page.goto(url)
        page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
        page.select_option("#network", "testnet")
        page.evaluate(SIGNING_HELPERS_JS)
        return page

    page = open_page()
    page.evaluate("""() => {
      const proto = window._bitcoin.Psbt.prototype, raf = window.requestAnimationFrame, later = window.setTimeout;
      const own = Object.getOwnPropertyDescriptor(Event.prototype, 'timeStamp');
      // The first signature takes ms: the page is frozen that long.
      T.slow = (ms) => { let first = true; T.frozen = 0;
        proto.signInput = function (...a) {
          if (first) { first = false; T.frozen = performance.now(); while (performance.now() - T.frozen < ms); T.thawed = performance.now(); }
          return T.realSign.apply(this, a); }; };
      T.presses = [];  // pointerdown also reaches a disabled button
      document.addEventListener('pointerdown', e => T.presses.push({ id: e.target.id, off: e.target.disabled === true, real: e.isTrusted,
        made: own.get.call(e), came: performance.now() }), true);
      // When the first frame with the Broadcast button on it was painted.
      T.watchPaint = () => { T.painted = 0; const b = document.getElementById('broadcastTx');
        const look = () => b.offsetParent ? later.call(window, () => { T.painted = performance.now(); }, 0) : raf.call(window, look);
        raf.call(window, look); };
      T.clock = (f) => Object.defineProperty(Event.prototype, 'timeStamp', f ? { configurable: true, get: f } : own);
      const held = [];
      T.holdPaint = () => { const asked = () => document.getElementById('pageDialog').open;  // a dialog is painted all the same
        window.requestAnimationFrame = f => asked() ? raf.call(window, f) : (held.push(f), 0);
        window.setTimeout = (f, ms, ...a) => ms === 200 && !asked() ? (held.push(f), 0) : later.call(window, f, ms, ...a); };
      T.releasePaint = () => { window.requestAnimationFrame = raf; window.setTimeout = later; held.splice(0).forEach(f => f()); };
    }""")

    def fill(kind):
        """A one-click Create of 51 coins, or a signed upload for Combine; returns the button that starts it."""
        page.evaluate("() => { T.stopCounting(); T.form(Array.from({ length: 51 }, () => [T.key('p2tr'), true]), 5064800);"
                      " document.getElementById('feeRate').value = '10'; window._fn.updateOutputPercentages(); window._fn.updateStepLayout(); }")
        if kind == "Combine":
            page.evaluate("""() => { const k = T.key('p2wpkh'); T.form([[T.key('p2wpkh'), true], [k, false]], 150000);
              window._fn.updateStepLayout(); T.other = k; }""")
            page.click("#createPsbt")
            page.wait_for_function("() => window._fn.lastPsbt")
            page.evaluate("() => { const p = T.created(); T.upload(T.sign(p, 1, T.other, 1)); }")
            page.click("#nextToSign")
        page.wait_for_timeout(300)
        page.evaluate("() => { T.presses.length = 0; T.watchPaint(); }")
        posts.clear()
        dialogs.clear()
        return "#combinePsbt" if kind == "Combine" else "#createPsbt"

    def where():
        """The middle of the Broadcast button, without scrolling to it."""
        return page.evaluate("""() => { const r = document.getElementById('broadcastTx').getBoundingClientRect();
          return [r.x + r.width / 2, r.y + r.height / 2, scrollY]; }""")

    def seen(at=0):
        """Wait until `at` ms after the final transaction was painted."""
        page.wait_for_function("(ms) => T.painted && performance.now() >= T.painted + ms", arg=at, polling=10)

    def under(x, y):
        """What a click there would hit. A disabled button gets no click event."""
        return page.evaluate("([x, y]) => { const e = document.elementFromPoint(x, y); return [e && e.id, !!e && e.disabled === true]; }", [x, y])

    def press():
        """Click where the Broadcast button is now: what was hit, whether it was disabled, ms after the paint."""
        page.evaluate("() => { T.presses.length = 0; }")
        page.mouse.click(*where()[:2])
        # A press inside the preview's frame is not seen here; it was made before now.
        return page.evaluate("() => { const p = T.presses[0] || { id: '', off: false, made: performance.now() }; return [p.id, p.off, p.made - T.painted]; }")

    def early_and_late(kind, slow, at):
        """Click at `at` ms after the paint, and again after a second. After a Combine the
        preview reports its height some 100 ms after the paint, and the button moves down
        by 460 px, so the click can hit the preview instead. An attempt counts only if its
        early click was on the button and in time, as measured in the page; otherwise it is
        repeated with a click 150 ms later. POSTs never decide that, and one that follows a
        click made too early fails the test, wherever that click went."""
        wrong, tries = 0, []
        for wait in range(at, at + 600, 150):
            start = fill(kind)
            page.evaluate("(ms) => T.slow(ms)", slow)
            page.click(start)
            seen(wait)
            hit, off, ms = press()
            page.wait_for_timeout(300)
            early = [hit, off, len(posts)]
            tries.append([*early, round(ms)])
            wrong += early[2] if ms < 700 else 0
            if hit == "broadcastTx" and 0 <= ms < 700:
                break
        else:
            return False, f"no early click hit the button in time: {tries}"
        seen(1000)
        for _ in range(4):
            if press()[0] == "broadcastTx":
                break
        page.wait_for_timeout(300)
        return early == ["broadcastTx", True, 0] and not wrong and len(posts) == 1 and not dialogs, f"{tries} {wrong} {len(posts)} {dialogs}"

    # ----------------------------------------------------------
    section("Click A. A click made while the page was frozen does not broadcast")
    # ----------------------------------------------------------
    page.set_viewport_size({"width": 1280, "height": 2400})  # both cards fit, so nothing scrolls
    # A dry run tells where the Broadcast button will be.
    page.evaluate("() => T.slow(0)")
    page.click(fill("Create"))
    seen(300)
    x, y, _ = where()
    for clock, js in (("", "null"), (", event times are 0", "() => 0"), (", event times count from 1970", "() => Date.now()")):
        # An attempt counts only if its click was made in the freeze, as measured in the page: on a
        # loaded machine it can come seconds later, when the button works. Only such a late click
        # is repeated, and a POST that follows any click made too early fails the test.
        wrong, late = 0, []
        for _ in range(4):
            start = fill("Create")
            page.evaluate(f"() => {{ T.slow(2000); T.clock({js}); }}")
            page.click(start)  # returns at the wait before the freeze
            time.sleep(0.7)
            page.mouse.click(x, y)  # real input for a page that cannot answer: returns after the freeze
            got = under(x, y)
            froze, thawed, painted = page.evaluate("() => [T.frozen, T.thawed, T.painted]")
            pressed = page.evaluate("() => T.presses.map(p => [p.id, p.real, Math.round(p.made), Math.round(p.came)])")
            print(f"    frozen {[round(froze), round(thawed)]}, pressed {pressed}")
            page.wait_for_timeout(200)
            made = pressed[-1][2]
            wrong += len(posts) if not painted or made < painted + 700 else 0
            in_freeze = len(pressed) == 2 and froze - 1 <= made <= thawed + 1
            if in_freeze or made < thawed:
                break
            late.append(made - round(thawed))
        test(f"a click in the freeze lands on the disabled Broadcast button and sends nothing{clock}",
             in_freeze and got == ["broadcastTx", True] and pressed[-1][:2] == ["broadcastTx", True] and not posts and not wrong and not dialogs,
             f"{got} {pressed} {len(posts)} {wrong}, ms after the freeze before: {late} {dialogs}")
        seen(1000)
        page.mouse.click(x, y)
        page.wait_for_timeout(300)
        test(f"the button works afterwards{clock}", len(posts) == 1 and not dialogs, f"{len(posts)} {dialogs}")
    page.evaluate("() => T.clock(null)")

    for kind in ("Create", "Combine"):
        ok, told = early_and_late(kind, 1200, 150)
        test(f"{kind}, slow: a click just after it shows is ignored, a later one sends", ok, told)
    ok, told = early_and_late("Combine", 0, 50)
    test("Combine, fast: a click just after it shows is ignored as well, a later one sends", ok, told)

    ONE = "T.form([[T.key('p2wpkh'), true]]); window._fn.updateStepLayout();"
    page.evaluate("() => { T.stopCounting(); " + ONE + " }")
    posts.clear()
    dialogs.clear()
    page.evaluate("() => T.holdPaint()")
    page.click("#createPsbt")
    page.wait_for_timeout(1000)
    at = where()[:2]
    early = under(*at)
    page.mouse.click(*at)
    page.wait_for_timeout(200)
    early.append(len(posts))
    page.evaluate("() => T.releasePaint()")
    for wait in (100, 400):
        page.wait_for_timeout(wait)
        page.mouse.click(*at)
    page.wait_for_timeout(100)
    early.append(len(posts))
    page.wait_for_timeout(400)
    page.mouse.click(*at)
    page.wait_for_timeout(300)
    test("one coin, fast: ignored before the paint and for 700 ms after it, then sent", early == ["broadcastTx", True, 0, 0]
         and len(posts) == 1 and not dialogs, f"{early} {len(posts)} {dialogs}")
    # The second line of defence: the button is not disabled, the click is still too early
    # Only a click made in time, on the enabled button, counts, as measured in the page; others are repeated.
    tries = []
    for _ in range(4):
        page.evaluate("() => { " + ONE + " T.presses.length = 0; T.watchPaint(); }")
        posts.clear()
        page.click("#createPsbt")
        seen(200)
        page.evaluate("() => { document.getElementById('broadcastTx').disabled = false; }")
        hit, off, ms = press()
        page.wait_for_timeout(200)
        tries.append([hit, off, len(posts), round(ms)])
        if ms < 650 and not off:
            break
    test("fast: an early click is ignored even if the button were enabled", tries[-1][:3] == ["broadcastTx", False, 0] and tries[-1][3] < 650
         and not any(sent for _, _, sent, ms in tries if ms < 650), f"{tries}")
    # An event made before the paint that arrives after it, with nothing slow in between
    page.evaluate("() => { T.form([[T.key('p2wpkh'), true]]); window._fn.updateStepLayout(); window.OLD = new MouseEvent('click', { bubbles: true }); }")
    posts.clear()
    page.wait_for_timeout(50)
    page.click("#createPsbt")
    page.wait_for_timeout(1100)
    page.evaluate("() => document.getElementById('broadcastTx').dispatchEvent(window.OLD)")
    page.wait_for_timeout(200)
    test("fast: a click made before the paint and delivered after the button is enabled is ignored",
         not posts and page.is_enabled("#broadcastTx"), f"{len(posts)}")
    posts.clear()
    page.evaluate("""() => { const real = performance.now.bind(performance); performance.now = () => real() + 120000;
      document.getElementById('broadcastTx').dispatchEvent(window.OLD); performance.now = real; }""")
    page.wait_for_timeout(300)
    test("control: event times that stay behind for minutes do not block the button for good", len(posts) == 1, f"{len(posts)}")

    raw = page.evaluate("() => { const k = T.key('p2wpkh'); return T.finalHex(T.sign(T.psbt(k), 0, k, 1)); }")
    posts.clear()
    page.evaluate("""(hex) => { window._fn.resetAll(); window._fn.showCard('cardBroadcast');
      window._fn.handleScannedQR(hex); document.getElementById('broadcastTx').click(); }""", raw)
    page.wait_for_timeout(200)
    early = len(posts)
    page.wait_for_timeout(900)
    page.click("#broadcastTx")
    page.wait_for_timeout(300)
    test("a scanned transaction: the same", early == 0 and posts == [raw], f"{early} {len(posts)} {dialogs}")

    # ----------------------------------------------------------
    section("Click B. Bad JSON is reported once, also where json() throws no SyntaxError")
    # ----------------------------------------------------------
    page.evaluate("""() => { window._fn.resetAll(); window.REAL_JSON = Response.prototype.json;
      Response.prototype.json = async function () { try { return JSON.parse(await this.text()); }
        catch { throw new DOMException('The string did not match the expected pattern.', 'SyntaxError'); } }; }""")

    tpub = page.evaluate("""() => { const v = window.__vendor;
      return v.BIP32Factory(v.ecc).fromSeed(window._Buffer.alloc(32, 5), window._bitcoin.networks.testnet).derivePath("m/84'/1'/0'").neutered().toBase58(); }""")

    def import_first():
        """Import the first address of a wallet: the lookup that is repeated when it fails."""
        page.evaluate("() => window._fn.resetAll()")
        page.fill("#fetchAddress", tpub)
        page.click("#fetchUtxosBtn")
        page.click(".hd-type-card >> nth=0")
        page.click("#hdAddrList input >> nth=0")
        asked.clear()
        page.click("#hdImportGo")
        page.wait_for_timeout(1800)
        said = page.inner_text("#hdImportOverlay") + page.text_content("#fetchStatus")
        page.evaluate("() => { document.getElementById('hdImportOverlay').style.display = 'none'; }")
        return len(asked), " ".join(said.split())[-300:]

    utxo["answer"] = (200, "<html>busy</html>")
    count, said = import_first()
    test("bad JSON as in Safari: asked once, 'not valid JSON'", count == 1 and "not valid JSON" in said, f"{count} {said}")
    utxo["answer"] = (200, "[]")
    page.evaluate("""() => { T.reads = 0; Response.prototype.json = window.REAL_JSON;
      for (const how of ['json', 'text']) { const real = Response.prototype[how];
        Response.prototype[how] = function () { return this.url.includes('/address/') && !T.reads++
          ? Promise.reject(new TypeError('network error')) : real.call(this); }; } }""")
    count, said = import_first()
    test("control: the connection lost while reading: asked again", count == 2 and "network error" not in said, f"{count} {said}")
    page.context.close()

    # ----------------------------------------------------------
    section("Click C. A local node from an https page: the message says what the browser does")
    # ----------------------------------------------------------
    def apply(on, url):
        on.evaluate("() => { document.getElementById('backendBody').style.display = ''; }")
        on.fill("#backendUrl", url)
        on.click("#backendApply")
        on.wait_for_function("() => !/^Checking/.test(document.getElementById('backendStatus').textContent)", timeout=15000)
        return on.text_content("#backendStatus")

    HINT = ("Not saved.\nCould not reach your node. Check that it is running.\nChrome: allow access to the local network when it asks, then try again.\n"
            "Safari: not possible from an https:// page; run Dustpan from your own computer.")
    page = open_page(secure + "/index.html")
    for url in ("http://127.0.0.1:9/api", "http://localhost:9/api"):
        said = apply(page, url)
        test(f"https page, {url}, no answer: what to do in Chrome and Safari, nothing else", said == HINT, said)
    page.evaluate("""() => { window.REAL_FETCH = window.fetch;
      window.fetch = () => Promise.reject(new DOMException('signal timed out', 'TimeoutError')); }""")
    said = apply(page, "http://127.0.0.1:9/api")
    test("the same when the request is held until it times out", said == HINT, said)
    page.evaluate("() => { window.fetch = async () => new Response('no', { status: 502 }); }")
    said = apply(page, "http://127.0.0.1:9/api")
    test("control: a node that answers with an error", "HTTP 502" in said and "Safari" not in said, said)
    page.evaluate("() => { window.fetch = window.REAL_FETCH; }")
    DOWN = "Not saved.\nCould not reach your node. Check that it is running and that the address and port are right."
    said = apply(page, "https://localhost:9/api")
    test("a node on https that is down: says so, without the security policy", said == DOWN, said)
    page.context.close()
    page = open_page()
    said = apply(page, "http://127.0.0.1:9/api")
    test("http page, a local node that is down: says so, without the security policy", said == DOWN, said)
    first = page.evaluate("""() => { const e = document.querySelector('#backendStatus .not-saved');
      return e && [e.textContent, getComputedStyle(e).color]; }""")
    test("\"Not saved.\" is on its own line, in light red", first == ["Not saved.", "rgb(255, 138, 128)"], f"{first}")
    said = apply(page, "https://evil.example/api")
    test("control: a blocked origin still gets the security-policy explanation",
         "is blocked." in said and "security policy" in said, said)
    # ----------------------------------------------------------
    section("Click D. A double-click on Sign and review (nothing is sent yet) sends nothing (the page as users get it)")
    # ----------------------------------------------------------
    # In the page: every press, and when the first frame with the Broadcast button was painted.
    WATCH = """(() => { const seen = window.SEEN = { presses: [], shown: 0, painted: 0 };
      addEventListener('pointerdown', e => seen.presses.push([e.target.id, e.timeStamp]), true);
      document.addEventListener('DOMContentLoaded', () => { const b = document.getElementById('broadcastTx');
        new MutationObserver(() => { if (seen.shown || !b.offsetParent) return;
          seen.shown = performance.now(); requestAnimationFrame(() => setTimeout(() => { seen.painted = performance.now(); }, 0));
        }).observe(document.body, { attributes: true, subtree: true, attributeFilter: ['style', 'class'] }); }); })()"""

    # Where the Broadcast button ends up depends on the fonts, so on Linux every second click
    # missed it. SAME holds it exactly where the Create button was, in a window that does not scroll.
    SAME = "both buttons in one place"

    def double_click(width, height, spot, gap):
        """A page with one finished form, and two clicks where its Create button is. Returns the
        page, what the second press hit, its ms after the paint and the ms between the presses."""
        key = page.evaluate("() => { const k = T.key('p2wpkh'); return [k.kp.toWIF(), k.address, T.key('p2wpkh').address]; }")
        user = browser.new_context(viewport={"width": width, "height": height}).new_page()  # no __TEST_MODE__
        user.add_init_script(WATCH)
        on_dialog(user, lambda d: (dialogs.append(d.message), d.accept()))
        user.route("**/*", route)
        user.route("**/v1/fees/recommended", lambda rt: rt.fulfill(status=200, content_type="application/json", headers=cors,
                   body='{"fastestFee":2,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}'))
        user.route("**/address/*/utxo", lambda rt, req: rt.fulfill(status=200, content_type="application/json", headers=cors,
                   body=json.dumps([{"txid": "ab" * 32, "vout": 0, "value": 100000, "status": {"confirmed": True}}] if key[1] in req.url else [])))
        user.goto(base)
        user.wait_for_function("() => document.getElementById('network').value === 'testnet'", timeout=20000)
        user.wait_for_timeout(300)
        user.fill("#fetchAddress", key[0])
        user.click("#fetchUtxosBtn")
        user.wait_for_function("() => document.getElementById('createPsbt').textContent === 'Sign and review (nothing is sent yet)'")
        user.fill("#outputContainer .output-address", key[2])
        user.locator("#createPsbt").scroll_into_view_if_needed()
        user.wait_for_timeout(300)
        box = user.locator("#createPsbt").bounding_box()
        at = [box["x"] + box["width"] / 2, box["y"] + (box["height"] / 2 if spot == "centre" else 5)]
        user.evaluate("""(y) => { SEEN.presses.length = 0;
          if (y === null) return;
          const card = document.getElementById('cardBroadcast'), button = document.getElementById('broadcastTx');
          let top = 0;
          card.style.position = 'relative';
          (function hold() {  // before every paint, whatever the preview's height is by then
            const box = button.getBoundingClientRect();
            if (box.height) card.style.top = (top += y - box.top - box.height / 2) + 'px';
            requestAnimationFrame(hold);
          })(); }""", at[1] if spot == SAME else None)
        posts.clear()
        dialogs.clear()
        user.mouse.click(*at)
        user.wait_for_timeout(gap)
        user.mouse.click(*at)
        # A press inside a frame is not seen here; it was made before now.
        presses, painted, now = user.evaluate("() => [SEEN.presses.slice(), SEEN.painted, performance.now()]")
        hit, made = presses[1] if len(presses) > 1 else ("", now)
        return user, hit, made - painted if painted else 0, made - presses[0][1]

    hits = []
    for width, height, spots, gaps in ((390, 844, ("centre", "top edge + 5"), (150, 300)), (1280, 900, ("centre", "top edge + 5"), (150, 300)),
                                       (390, 2400, (SAME,), (300, 450)), (1280, 2400, (SAME,), (300, 450))):
        for spot in spots:
            for gap in gaps:
                late, sent = [], 0
                for _ in range(4):
                    user, hit, after, between = double_click(width, height, spot, gap)
                    user.wait_for_timeout(500)
                    early = len(posts)
                    times = f"second press {after:.0f} ms after the paint, {between:.0f} ms after the first"
                    if after < 700:
                        sent += early  # fails the test, also when the attempt is repeated
                        if spot != SAME or hit == "broadcastTx":
                            break
                    # A loaded machine: that was no double-click, and the button may work by now.
                    late.append(f"{times}, over {hit or 'nothing'}")
                    print(f"    {width} px, {spot}, {gap} ms apart: repeated, {late[-1]}")
                    if len(late) < 4:
                        user.context.close()
                in_time = after < 700 and (spot != SAME or hit == "broadcastTx")
                hits.append(hit if in_time else "")
                test(f"{width} px, {spot}, {gap} ms apart: no POST (second click over: {hit or 'nothing'})",
                     in_time and early == sent == 0 and not dialogs and user.is_visible("#broadcastTx"), f"{early} POSTs, {sent} in all, {times}; before: {late} {dialogs}")
                if not in_time:
                    user.context.close()
                    continue
                user.wait_for_timeout(600)
                user.click("#broadcastTx")
                user.wait_for_timeout(300)
                test(f"{width} px, {spot}, {gap} ms apart: a later click sends", early == 0 and len(posts) == 1
                     and user.text_content("#broadcastResult").startswith("Broadcasted TXID:"), f"{early} {len(posts)} {dialogs}")
                user.context.close()
    test("some of those second clicks were really over the Broadcast button", "broadcastTx" in hits, f"{hits}")
    page.context.close()


def dialog_sections(browser, base):
    """The page's own questions and messages: how they answer, and that nothing may change meanwhile."""
    posts, dialogs, errors, open_pages = [], [], [], []

    def route(rt, req):
        cors = {"Access-Control-Allow-Origin": "*"}
        if req.method == "POST":
            posts.append((req.url, req.post_data))
            return rt.fulfill(status=200, content_type="text/plain", headers=cors, body=txid_of(req.post_data))
        if req.url.endswith("/blocks/tip/height"):
            return rt.fulfill(status=200, content_type="text/plain", headers=cors, body="900000")
        if req.url.startswith(base.rsplit("/", 1)[0]) or req.url.startswith(("data:", "blob:")):
            return rt.continue_()
        return rt.abort()

    def open_page(quick=True, handler=None, init="", **context):
        """By default its dialogs stay open: the test answers them."""
        for old in open_pages:
            old.context.close()
        page = browser.new_context(**context).new_page()
        open_pages[:] = [page]
        page.on("pageerror", lambda e: errors.append(str(e)))
        on_dialog(page, handler or (lambda d: dialogs.append((d.type, d.message))), quick=quick)
        page.add_init_script("window.__TEST_MODE__ = true;" + init)
        page.route("**/*", route)
        page.goto(base)
        page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
        page.select_option("#network", "testnet")
        page.wait_for_function("() => window._fn.tipHeight === 900000", timeout=10000)
        page.evaluate(SIGNING_HELPERS_JS)
        page.evaluate("() => { window._fn.txRetryUnit = 1; T.countSigning(); }")
        dialogs.clear()
        return page

    RATE = "The fee rate is 1200 sat/vB, which is unusually high."
    NOTHING = "Nothing was created or signed: "
    CHANGED = "something on the page changed while the question was open. Check the page, then try again."
    SERVER = CHANGED.replace("something on the page", "the server under Backend")
    GONE = "the page was reset or the network changed while the question was open. Check the page, then try again."
    KEYS = "() => { window.K = T.key('p2wpkh'); T.form([[K, true]]); document.getElementById('feeRate').value = '1200'; T.signCalls = 0; }"
    STATE = """() => ({ open: document.getElementById('pageDialog').open, signed: T.signCalls, tx: window._fn.finalTxHex,
      text: document.getElementById('dialogText').textContent, focus: document.activeElement.id,
      yes: document.getElementById('dialogYes').textContent, no: document.getElementById('dialogNo').textContent,
      held: [document.getElementById('dialogYes').disabled, document.getElementById('dialogNo').getAttribute('aria-disabled')] })"""

    def ask(page, setup=KEYS, button="#createPsbt"):
        """The form of `setup`, and a click that opens a question about it. Returns STATE."""
        page.evaluate(setup)
        dialogs.clear()
        page.click(button)
        page.wait_for_function("() => document.getElementById('pageDialog').open", timeout=10000)
        return page.evaluate(STATE)

    def usable():
        """Waits until the buttons answer, however busy the machine is."""
        page.wait_for_function("() => { const n = document.getElementById('dialogNo'); return n.getAttribute('aria-disabled') === 'false'; }", timeout=10000)

    def unsigned(s):
        return s["signed"] == 0 and s["tx"] is None

    # ----------------------------------------------------------
    section("Dialogs A. Who answers a question, and when (the real 700 ms)")
    # ----------------------------------------------------------
    page = open_page(quick=False)
    # Longer for the two Escapes only: on a busy machine 700 ms can be over before they are
    # pressed, and then Escape rightly means no. The real time is measured further down.
    page.evaluate("() => { window.__DIALOG_WAIT_MS__ = 5000; }")
    s = ask(page)
    test("a question names the act on its buttons, and the safe one has the focus",
         [s["yes"], s["no"], s["focus"]] == ["Sign anyway", "Go back", "dialogNo"] and s["text"].startswith(RATE), f"{s}")
    test("no button can be used at first, and nothing is signed", s["held"] == [True, "true"] and unsigned(s), f"{s}")
    spots = {b: page.evaluate("(b) => { const r = document.getElementById(b).getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }", b)
             for b in ("dialogYes", "dialogNo")}
    page.evaluate("""() => { window.seen = []; const d = document.getElementById('pageDialog');
      d.addEventListener('cancel', e => seen.push(e.cancelable)); }""")
    page.keyboard.press("Escape")
    page.wait_for_timeout(100)
    s = page.evaluate(STATE)
    test("Escape at once does nothing: the same dialog stays, it is not even closed and shown again",
         s["open"] and s["text"].startswith(RATE) and s["held"] == [True, "true"] and unsigned(s) and len(dialogs) == 1
         and page.evaluate("() => seen") == [True], f"{s} {dialogs} {page.evaluate('() => seen')}")
    # Chrome asks only once per click or key: the next Escape closes the dialog whatever the page
    # says. (page.evaluate() counts as a click, so there is none between the two.)
    page.keyboard.press("Escape")
    page.wait_for_timeout(50)
    page.keyboard.press("Escape")
    page.wait_for_timeout(100)
    s = page.evaluate(STATE)
    test("a second one, which Chrome lets nobody prevent: the question is shown again and still waits",
         s["open"] and s["text"].startswith(RATE) and s["held"] == [True, "true"] and s["focus"] == "dialogNo" and unsigned(s)
         and page.is_disabled("#createPsbt") and len(dialogs) == 2, f"{s} {dialogs}")
    dialogs.clear()
    usable()
    page.evaluate("() => { delete window.__DIALOG_WAIT_MS__; }")
    page.keyboard.press("Escape")
    page.wait_for_timeout(200)
    s = page.evaluate(STATE)
    test("Escape means no: nothing is created, signed or said", not s["open"] and unsigned(s) and dialogs == [], f"{s} {dialogs}")
    test("no address stays in the closed dialog", s["text"] == "", s["text"])
    test("Create can be used again", page.is_enabled("#createPsbt"))

    # The Create button lies exactly where a button of the dialog will be.
    COVER = """([x, y]) => { const b = document.getElementById('createPsbt');
      Object.assign(b.style, { transition: 'none', translate: 'none', width: '80px', position: 'relative', zIndex: 9 });
      const r = b.getBoundingClientRect(); b.style.translate = `${x - r.x - r.width / 2}px ${y - r.y - r.height / 2}px`; }"""
    for spot in ("dialogYes", "dialogNo"):
        page.evaluate(KEYS)
        page.evaluate(COVER, spots[spot])
        dialogs.clear()
        page.mouse.click(*spots[spot])
        page.wait_for_function("() => document.getElementById('pageDialog').open && (window.OPENED = performance.now())")
        page.wait_for_timeout(100)
        page.mouse.click(*spots[spot])
        page.wait_for_timeout(300)
        s = page.evaluate(STATE)
        test(f"double-click on Create over {spot}: the second click answers nothing", s["open"] and unsigned(s) and len(dialogs) == 1, f"{s}")
        usable()
        s = page.evaluate(STATE)
        took = page.evaluate("() => performance.now() - window.OPENED")
        test(f"{spot}: usable after 700 ms", s["held"] == [False, "false"] and s["open"] and took >= 600, f"{took} {s}")
        page.mouse.click(*spots[spot])
        page.wait_for_timeout(500)
        s = page.evaluate(STATE)
        test(f"{spot}: a click then answers", not s["open"] and s["signed"] == (1 if spot == "dialogYes" else 0)
             and bool(s["tx"]) == (spot == "dialogYes"), f"{s}")

    page = open_page(quick=False)
    ask(page)
    since = page.evaluate("() => performance.now()")
    page.mouse.click(3, 3)
    usable()
    page.mouse.click(3, 3)
    test("a click outside does nothing", page.evaluate(STATE)["open"] and len(dialogs) == 1)
    page.evaluate("""(t) => { const e = new MouseEvent('click'); Object.defineProperty(e, 'timeStamp', { value: t });
      document.getElementById('dialogYes').dispatchEvent(e); }""", since)
    s = page.evaluate(STATE)
    test("a click made before that and delivered after it does not answer", s["open"] and unsigned(s), f"{s}")
    page.evaluate("""() => { Object.defineProperty(document, 'hidden', { value: false, configurable: true });
      document.dispatchEvent(new Event('visibilitychange')); }""")
    test("a tab that was hidden: the time starts again when it is shown", page.evaluate(STATE)["held"] == [True, "true"])
    usable()
    page.keyboard.press("Escape")
    page.wait_for_function("() => !document.getElementById('pageDialog').open && !document.getElementById('createPsbt').disabled")
    ask(page)
    page.keyboard.press("Enter")
    test("Enter in the first moment answers nothing", page.evaluate(STATE)["open"])
    usable()
    page.keyboard.press("Enter")
    page.wait_for_timeout(300)
    s = page.evaluate(STATE)
    test("Enter on the focused button means no", not s["open"] and unsigned(s) and len(dialogs) == 1, f"{s}")

    page.evaluate("() => { window._fn.tell('A message.'); }")
    s = page.evaluate(STATE)
    page.mouse.click(*page.evaluate("() => { const r = document.getElementById('dialogNo').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }"))
    page.wait_for_timeout(200)
    test("a message has one button, which an early click does not press", page.evaluate(STATE)["open"] and s["no"] == "OK"
         and s["focus"] == "dialogNo" and not page.is_visible("#dialogYes") and page.is_visible("#dialogNo"), f"{s}")
    page.wait_for_timeout(700)
    page.click("#dialogNo")
    test("later it does", not page.evaluate(STATE)["open"])

    # A final transaction under the dialog
    page.evaluate("() => { T.form([[T.key('p2wpkh'), true]]); }")
    page.click("#createPsbt")
    page.wait_for_function("() => window._fn.finalTxHex && !document.getElementById('broadcastTx').disabled", timeout=10000)
    page.evaluate("() => { window._fn.tell('A message.'); }")
    page.wait_for_timeout(900)
    page.click("#dialogNo")
    test("closing a dialog holds the Broadcast button back again", page.is_disabled("#broadcastTx"))

    # ----------------------------------------------------------
    section("Dialogs B. Several at once")
    # ----------------------------------------------------------
    page = open_page(quick=False)
    page.evaluate("""() => { window.got = []; const F = window._fn;
      F.tell('one').then(() => got.push('one'));
      F.ask('two', 'Yes, two', 'No').then(a => got.push(a));
      F.tell('three').then(() => got.push('three')); }""")
    seen = []
    for _ in range(3):
        s = page.evaluate(STATE)
        seen.append((s["text"], s["held"]))
        page.click("#dialogYes" if s["text"] == "two" else "#dialogNo")
        page.wait_for_timeout(50)
    test("they wait their turn, none is lost, and each one holds its buttons back again",
         seen == [(t, [True, "true"]) for t in ("one", "two", "three")] and page.evaluate("() => got") == ["one", True, "three"]
         and not page.evaluate(STATE)["open"], f"{seen} {page.evaluate('() => got')}")
    page.evaluate("""() => { window.got = []; const F = window._fn;
      F.ask('open question', 'Yes', 'No').then(a => got.push(a));
      F.tell('a message').then(() => got.push('message'));
      F.ask('waiting question', 'Yes', 'No').then(a => got.push(a)); F.resetAll(); }""")
    s = page.evaluate(STATE)
    test("a reset answers every question with no and keeps the message",
         s["text"] == "a message" and page.evaluate("() => got") == [False, False], f"{s} {page.evaluate('() => got')}")
    page.click("#dialogNo")
    test("then nothing is open", not page.evaluate(STATE)["open"])

    page.evaluate("""() => { window.got = []; const F = window._fn;
      F.ask('first', 'Yes', 'No').then(a => got.push(a)); F.tell('second').then(() => got.push('second')); }""")
    usable()
    page.keyboard.press("Escape")
    page.wait_for_timeout(100)
    s = [page.evaluate(STATE), page.evaluate("() => got")]
    test("two waiting: one Escape answers the first only", s[0]["open"] and s[0]["text"] == "second" and s[1] == [False], f"{s}")
    for _ in range(2):
        page.keyboard.press("Escape")
        page.wait_for_timeout(50)
    s = [page.evaluate(STATE), page.evaluate("() => got")]
    test("more of them at once: the message stays until it could be read", s[0]["open"] and s[0]["text"] == "second" and s[1] == [False], f"{s}")
    usable()
    page.keyboard.press("Escape")
    page.wait_for_timeout(100)
    test("then Escape closes it", not page.evaluate(STATE)["open"] and page.evaluate("() => got") == [False, "second"])

    # ----------------------------------------------------------
    section("Dialogs B2. The browser fails to show or close a dialog")
    # ----------------------------------------------------------
    # The next call of `name` throws.
    BREAK = """(name) => { const P = HTMLDialogElement.prototype, real = P[name]; window.broke = 0;
      P[name] = function () { P[name] = real; window.broke++; throw new DOMException('secret text', 'InvalidStateError'); }; }"""
    ROWS = """() => ({ rows: document.querySelectorAll('#utxoContainer [data-utxo]').length, keys: held.map(r => window._fn.getRowWif(r) !== ''),
      broke: window.broke, got: window.got, threw: window.threw })"""
    RESET = """() => { window.threw = null; try { window._fn.resetAll(); } catch (e) { window.threw = e.name; } }"""
    logged = []
    for name, broken in (("close it", "close"), ("show the next one", "showModal")):
        page = open_page()
        page.on("console", lambda m: logged.append(m.text) if m.type == "error" and "Failed to load" not in m.text else None)
        ask(page)
        page.evaluate("""() => { window.got = []; window.threw = null; window._fn.tell('a message').then(() => got.push('message'));
          window.held = [...document.querySelectorAll('#utxoContainer [data-utxo]')]; }""")
        before = page.evaluate(ROWS)
        logged.clear()
        page.evaluate(BREAK, broken)
        page.evaluate(RESET)
        page.wait_for_timeout(100)
        after = page.evaluate(ROWS)
        s = page.evaluate(STATE)
        test(f"Reset with an open question, and the browser fails to {name}: no row and no key is left, nothing is signed",
             before["rows"] == 1 and before["keys"] == [True] and after["rows"] == 0 and after["keys"] == [False]
             and after["broke"] == 1 and after["threw"] is None and unsigned(s), f"{before} {after} {s}")
        test("only the name of the error is logged", len(logged) == 1 and logged[0].endswith("InvalidStateError"), f"{logged}")
        if broken == "close":
            test("the message that waited is still shown", s["open"] and s["text"] == "a message", f"{s}")
            page.click("#dialogNo")
            page.wait_for_timeout(50)
            s = page.evaluate(STATE)
        test("and then Create says why it stopped", s["open"] and s["text"] == NOTHING + GONE, f"{s}")
        page.click("#dialogNo")
        test("nothing is left open", not page.evaluate(STATE)["open"] and page.evaluate("() => got") == ["message"], f"{page.evaluate(STATE)}")
        page.evaluate("() => T.form([[T.key('p2wpkh'), true]])")
        page.click("#createPsbt")
        page.wait_for_function("() => window._fn.finalTxHex", timeout=5000)
        test("the new page works", page.evaluate("() => T.signCalls") == 1)

    page = open_page()
    page.on("console", lambda m: logged.append(m.text) if m.type == "error" and "Failed to load" not in m.text else None)
    page.evaluate(KEYS)
    logged.clear()
    page.evaluate(BREAK, "showModal")
    page.click("#createPsbt")
    page.wait_for_timeout(300)
    s = page.evaluate(STATE)
    test("a question that could not be shown is a no: nothing is created or signed",
         not s["open"] and s["text"] == "" and unsigned(s) and page.evaluate("() => window.broke") == 1 and page.is_enabled("#createPsbt"), f"{s}")
    test("the log has the error's name, not the question", len(logged) == 1 and logged[0].endswith("InvalidStateError"), f"{logged}")
    dialogs.clear()
    page.click("#createPsbt")
    page.wait_for_function("() => document.getElementById('pageDialog').open", timeout=5000)
    page.click("#dialogYes")
    page.wait_for_function("() => window._fn.finalTxHex", timeout=5000)
    test("the next question works, and its yes signs", page.evaluate("() => T.signCalls") == 1 and len(dialogs) == 1, f"{dialogs}")
    page = open_page()
    page.evaluate(KEYS)
    page.evaluate("""() => { document.querySelector('.locktime-preset[data-mode="block"]').click();
      const h = document.getElementById('locktimeBlock'); h.value = '900500'; h.dispatchEvent(new Event('input')); T.signCalls = 0; }""")
    dialogs.clear()
    page.click("#createPsbt")
    page.click("#dialogYes")
    page.wait_for_function("() => document.getElementById('dialogText').textContent.startsWith('Lock time')")
    s = page.evaluate(STATE)
    test("two questions about one transaction: the first yes signs nothing", unsigned(s) and len(dialogs) == 2, f"{s} {dialogs}")
    page.click("#dialogYes")
    page.wait_for_function("() => window._fn.finalTxHex", timeout=5000)
    test("the second yes signs it", page.evaluate("() => T.signCalls") == 1 and len(dialogs) == 2, f"{dialogs}")

    # ----------------------------------------------------------
    section("Dialogs C. Something changes while Create asks: nothing is signed")
    # ----------------------------------------------------------
    def answered(change, button="#dialogYes"):
        """Changes the page behind the open question, then says yes if it is still open. Returns STATE."""
        page.evaluate(change)
        if len(dialogs) == 1:
            page.click(button)
        page.wait_for_timeout(350)
        s = page.evaluate(STATE)
        if s["open"]:
            page.click("#dialogNo")
        return s

    ROW = "document.querySelector('#utxoContainer [data-utxo]')"
    FIELD = "document.getElementById('%s').value = '%s'"
    for what, change, why in (
        ("a coin is added", "() => T.addRow(T.key('p2wpkh'), true)", CHANGED),
        ("a coin is removed and another one added", f"() => {{ {ROW}.remove(); T.addRow(T.key('p2wpkh'), true); }}", CHANGED),
        ("the amount of a coin", f"() => {{ {ROW}.querySelectorAll('input')[2].value = '100001'; }}", CHANGED),
        ("the script of a coin", f"() => {{ {ROW}.querySelectorAll('input')[3].value = T.key('p2wpkh').spk; }}", CHANGED),
        ("the key of a coin", f"() => window._fn.setRowWif({ROW}, T.key('p2wpkh').kp.toWIF())", CHANGED),
        ("the key is removed", f"() => window._fn.clearRowWif({ROW})", CHANGED),
        ("the amount of an output", "() => { document.querySelector('.output-value').value = '80000'; }", CHANGED),
        ("the address of an output", "() => { document.querySelector('.output-address').value = T.key('p2wpkh').address; }", CHANGED),
        ("an output is added", "() => window._fn.addOutput(null, T.key('p2wpkh').address, 1000)", CHANGED),
        ("the tip", "() => { %s; }" % (FIELD % ("tipSats", "500")), CHANGED),
        ("the fee rate", "() => { %s; }" % (FIELD % ("feeRate", "1201")), CHANGED),
        ("the lock time", "() => window._fn.setLocktimeMode('none')", CHANGED),
        ("the software-signer box", "() => { const b = document.getElementById('softwareSignerOverride'); b.checked = !b.checked; }", CHANGED),
        ("the network", "() => { %s; }" % (FIELD % ("network", "mainnet")), CHANGED),
        ("the backend", "() => window._fn.setBackendOverride('testnet', 'http://localhost:9/api')", SERVER),
        ("the result of an earlier broadcast", "() => { document.getElementById('broadcastResult').textContent = 'Broadcasted TXID'; }", CHANGED),
        ("a previous transaction arrives", "() => window._fn.rawTxCache.set(K.txid, K.prev.toHex())", CHANGED),
        ("the page is reset", "() => window._fn.resetAll()", GONE),
    ):
        page = open_page()
        ask(page)
        s = answered(change)
        test(f"{what}: nothing is signed, and the page says so", unsigned(s) and s["text"] == NOTHING + why
             and [t for t, _ in dialogs] == ["confirm", "alert"], f"{s} {dialogs}")
        test(f"{what}: Create can be used again", page.is_enabled("#createPsbt"))

    page = open_page()
    ask(page)
    s = answered("() => { window._fn.tipHeight = 900001; }")
    test("control: a new chain tip is no change, and what was asked about is signed", s["signed"] == 1 and bool(s["tx"]) and len(dialogs) == 1, f"{s}")
    paid = page.evaluate("() => { const o = window._bitcoin.Transaction.fromHex(window._fn.finalTxHex).outs; return [o.length, Number(o[0].value)]; }")
    test("control: the amount is the one of the form", paid == [1, 90000], f"{paid}")
    # The page also waits for a paint between the last yes and the signing.
    AFTER_YES = """async () => { document.getElementById('dialogYes').click();
      for (let i = 0; i < 50; i++) await null;
      if (document.getElementById('pageDialog').open || T.signCalls) return false;
      document.getElementById('feeRate').value = '1201'; return true; }"""
    for what, form, button, nothing in (("Create", KEYS, "#createPsbt", NOTHING), ("Combine", """() => { window.K = T.key('p2wpkh'); T.form([[K, true]]);
      T.upload(T.psbt(K)); window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; T.signCalls = 0; }""",
                                         "#combinePsbt", "Nothing was combined or signed: ")):
        page = open_page()
        ask(page, form, button)
        usable()
        ready = page.evaluate(AFTER_YES)
        page.wait_for_timeout(350)
        s = page.evaluate(STATE)
        test(f"{what}: a change after the yes and before the signing stops it too", ready and unsigned(s) and s["text"] == nothing + CHANGED, f"{ready} {s}")

    page = open_page()
    ask(page)
    page.evaluate("() => { document.getElementById('createPsbt').onclick(); }")
    page.evaluate("() => { document.getElementById('network').value = 'mainnet'; document.getElementById('network').dispatchEvent(new Event('change')); }")
    test("another Create or a network change while it asks does nothing", len(dialogs) == 1 and page.input_value("#network") == "testnet", f"{dialogs}")
    s = answered("() => {}")
    test("and the question still counts once", s["signed"] == 1 and len(dialogs) == 1, f"{s} {dialogs}")

    # ----------------------------------------------------------
    section("Dialogs D. The same for Combine")
    # ----------------------------------------------------------
    FOREIGN = """() => { window.K = T.key('p2wpkh'); T.form([[K, true]]); T.upload(T.psbt(K)); window._fn.showCard('cardBroadcast');
      document.getElementById('combineSection').style.display = ''; T.signCalls = 0; }"""
    COMBINED = "Nothing was combined or signed: "
    for what, change, why in (
        ("another PSBT is added", "() => T.upload(T.psbt(T.key('p2wpkh')))", CHANGED),
        ("the PSBT is replaced", "() => { window._fn.psbtAccumulator.length = 0; T.upload(T.psbt(K)); }", CHANGED),
        ("the key is removed", f"() => window._fn.clearRowWif({ROW})", CHANGED),
        ("the key is another one", f"() => window._fn.setRowWif({ROW}, T.key('p2wpkh').kp.toWIF())", CHANGED),
        ("the amount of a coin", f"() => {{ {ROW}.querySelectorAll('input')[2].value = '100001'; }}", CHANGED),
        ("an intent appears", "() => window._fn.freezeIntentFromPsbt(T.psbt(K))", CHANGED),
        ("the page is reset", "() => window._fn.resetAll()", GONE),
    ):
        page = open_page()
        s = ask(page, FOREIGN, "#combinePsbt")
        test(f"setup, {what}: Combine asks", s["yes"] == "Sign this transaction" and "was not built in this session" in s["text"], f"{s}")
        s = answered(change)
        test(f"{what}: nothing is signed, and the page says so", unsigned(s) and s["text"] == COMBINED + why, f"{s} {dialogs}")
    page = open_page()
    ask(page, FOREIGN, "#combinePsbt")
    page.evaluate("() => { document.getElementById('combinePsbt').onclick(); }")
    s = answered("() => {}")
    test("control: unchanged, it is signed once", s["signed"] == 1 and bool(s["tx"]) and len(dialogs) == 1, f"{s} {dialogs}")
    # Combine compares the previous transactions itself, so one that arrives stops it only when it contradicts
    LIAR = FOREIGN.replace("T.form(", "const p = K.prev.clone(); p.outs[0].value = 900000n; K.prev = p; K.txid = p.getId(); T.form(", 1)
    for what, form, ok in (("agrees", FOREIGN, True), ("names another amount", LIAR, False)):
        page = open_page()
        ask(page, form, "#combinePsbt")
        s = answered("() => window._fn.rawTxCache.set(K.txid, K.prev.toHex())")
        test(f"a previous transaction that arrives while Combine asks {what}: {'signed once' if ok else 'nothing is signed, and the page says why'}",
             (s["signed"] == 1 and bool(s["tx"]) and len(dialogs) == 1) if ok else unsigned(s) and s["text"].startswith("Error combining the signatures: "), f"{s} {dialogs}")

    # ----------------------------------------------------------
    section("Dialogs E. The same when the final transaction leaves the page")
    # ----------------------------------------------------------
    # The preview reports its height a little later and pushes the buttons down: a click made
    # meanwhile lands in its frame. So the setup ends 300 ms after the last report.
    EDITED = """() => { T.form([[T.key('p2wpkh'), true]]);
      const grown = new Promise(done => { let last; setTimeout(done, 10000);
        window.addEventListener('message', e => { if (e.data && e.data.type === 'psbt-decoder:height') { clearTimeout(last); last = setTimeout(done, 300); } }); });
      return document.getElementById('createPsbt').onclick().then(() => {
        window.HEX = window._fn.finalTxHex; document.querySelector('.output-value').value = '70000'; document.getElementById('showFinalTxQr').style.display = ''; return grown; }); }"""
    OTHER = "() => { const k = T.key('p2wpkh'); window._fn.finalTxHex = T.finalHex(T.sign(T.psbt(k), 0, k, 1)); }"
    for button, act, nothing in (("#broadcastTx", "Send", "Not sent: "), ("#downloadFinalPsbt", "Download", "Nothing was downloaded: "),
                                 ("#showFinalTxQr", "Show", "The QR code was not shown: ")):
        for what, change in (("another transaction", OTHER), ("the backend", "() => window._fn.setBackendOverride('testnet', 'http://localhost:9/api')"),
                             ("the network", "() => { %s; }" % (FIELD % ("network", "mainnet"))), (None, "() => {}")):
            page = open_page()
            files = []
            page.on("download", lambda d: files.append(d))
            posts.clear()
            s = ask(page, EDITED, button)
            test(f"setup, {act}, {what}: asks", s["yes"] == f"{act} this transaction" and "The form changed after" in s["text"], f"{s}")
            page.evaluate("(b) => { document.querySelector(b).onclick(); }", button)
            hex_ = page.evaluate("() => HEX")
            s = answered(change)
            done = [[p for _, p in posts], len(files), page.is_visible("#finalTxQrDisplay")]
            if what:
                test(f"{act}, {what} changed: nothing leaves the page, and it says so", done == [[], 0, False]
                     and s["text"] == nothing + (SERVER if what == "the backend" else CHANGED), f"{done} {s}")
            else:
                test(f"{act}, unchanged: done once", done == [[hex_] if act == "Send" else [], int(act == "Download"), act == "Show"]
                     and len(dialogs) == 1, f"{done} {dialogs}")

    # ----------------------------------------------------------
    section("Dialogs F. Reset and network change")
    # ----------------------------------------------------------
    ROWS = "() => T.form([[T.key('p2wpkh'), true]])"
    COUNT = "() => [document.getElementById('network').value, document.querySelectorAll('#utxoContainer [data-utxo]').length]"
    for what, button, buttons, nothing, after in (
        ("step circle", '#stepIndicator .step[data-step="1"]', ["Clear and start again", "Stay here"], "Nothing was cleared: ", ["testnet", 0]),
        ("network", None, ["Switch to Mainnet and clear", "Stay on Testnet4"], "The network was not changed: ", ["mainnet", 0])):
        for change, want in ((None, after), ("no", ["testnet", 1]), ("() => T.addRow(T.key('p2wpkh'), true)", ["testnet", 2]),
                             ("() => { document.getElementById('broadcastResult').textContent = 'Broadcasted TXID'; }", ["testnet", 1])):
            page = open_page()
            asked = []
            page.on("request", lambda r: asked.append(r.url))
            page.evaluate(ROWS)
            page.wait_for_timeout(100)
            asked.clear()
            dialogs.clear()
            page.click(button) if button else page.select_option("#network", "mainnet")
            s = page.evaluate(STATE)
            test(f"{what}, {change}: asks, and until the answer nothing changes or is requested",
                 [s["yes"], s["no"]] == buttons and page.evaluate(COUNT) == ["testnet", 1] and asked == [], f"{s} {asked}")
            if what == "step circle":
                test(f"{what}, {change}: the question says that the page is cleared",
                     s["text"] == "Clear the page and start again? Any unsaved progress will be lost.", f"{s}")
            s = answered(change if change not in (None, "no") else "() => {}", "#dialogNo" if change == "no" else "#dialogYes")
            test(f"{what}, {change}: afterwards", page.evaluate(COUNT) == want
                 and s["text"] == (nothing + CHANGED if change not in (None, "no") else ""), f"{page.evaluate(COUNT)} {s}")

    # The safe button names the network that a no keeps, and so does the dropdown behind it
    NAMES = "() => [document.getElementById('dialogNo').textContent, document.getElementById('network').selectedOptions[0].text]"
    for picked, kept in (("mainnet", "Testnet4"), ("testnet", "Mainnet")):
        page = open_page()
        if picked == "testnet":
            page.select_option("#network", "mainnet")
        page.evaluate(ROWS)
        page.select_option("#network", picked)
        shown = page.evaluate(NAMES)
        page.click("#dialogNo")
        page.wait_for_timeout(200)
        test(f"another network picked on {kept}: the button and the dropdown name {kept}, and it stays",
             shown == [f"Stay on {kept}", kept] and page.evaluate(NAMES)[1] == kept, f"{shown} {page.evaluate(NAMES)}")

    # ----------------------------------------------------------
    section("Dialogs G0. A list of outputs: how many and how much first, and nothing after it")
    # ----------------------------------------------------------
    LIST = """() => 'It will actually send 3 outputs, 1,515,000 sats in all:\\n#1: 50,001 sats (0.00050001 BTC)\\n' + TO[0] +
      '\\n\\n#2: 1,463,999 sats (0.01463999 BTC)\\n' + TO[1] + '\\n\\n#3: 1,000 sats (0.00001 BTC)\\n' + TO[2]"""
    FORM3 = """const keys = Array.from({ length: 16 }, () => T.key('p2wpkh')); T.form(keys.map(k => [k, true]), 50001);
      keys.forEach(k => window._fn.rawTxCache.set(k.txid, k.prev.toHex()));  // else Create asks about their amounts
      window.TO = [T.dest, T.key('p2tr').address, T.key('p2wpkh').address];
      window._fn.addOutput(null, TO[1], 1463999); window._fn.addOutput(null, TO[2], 1000); document.getElementById('feeRate').value = '70';"""
    page = open_page()
    s = ask(page, "() => { " + FORM3 + """
      T.upload(window._fn.createPsbtFromInputs(window._fn.gatherInputs(), window._fn.gatherOutputs(), 0, ''));
      window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; }""", "#combinePsbt")
    test("a transaction from elsewhere: the warning and the fee, then the list",
         s["text"] == "This transaction was not built in this session (or its outputs differ from what you created).\n\n"
         "Go ahead only if every address and amount below is right.\n\n"
         "Total in: 1,600,000 sats\nTotal out: 1,515,000 sats\nFee: 85,000 sats\n\n" + page.evaluate(LIST), f"{s}")
    page = open_page()
    s = ask(page, "() => { " + FORM3 + """
      return document.getElementById('createPsbt').onclick().then(() => { document.querySelector('.output-value').value = '40000'; }); }""", "#broadcastTx")
    # Very large text on a small screen: the dialog itself scrolls too
    page.click("#dialogNo")
    page.set_viewport_size({"width": 360, "height": 420})
    page.evaluate("() => { document.getElementById('dialogText').style.fontSize = '40px'; document.getElementById('dialogNo').style.fontSize = '90px'; }")
    page.click("#broadcastTx")
    page.wait_for_function("() => document.getElementById('pageDialog').open")
    page.wait_for_timeout(100)
    top = page.evaluate("""() => { const d = document.getElementById('pageDialog'), t = document.getElementById('dialogText');
      return [d.scrollTop, t.scrollTop, document.activeElement.id, d.scrollHeight > d.clientHeight || t.scrollHeight > t.clientHeight]; }""")
    test("a long question opens at its top, with the safe button focused", top == [0, 0, "dialogNo", True], f"{top}")
    test("a form edited after Create: what to do about it, then the list of the real transaction",
         s["text"] == "The form changed after you created this transaction. Those changes are NOT in this transaction.\n\n"
         "To use the changed form, go back to step 1 and press \"Sign and review (nothing is sent yet)\".\n\n" + page.evaluate(LIST), f"{s}")

    # The Broadcast button behind a dialog: another destination, then the dialog closes
    page = open_page()
    ask(page, EDITED, "#downloadFinalPsbt")
    posts.clear()
    page.evaluate("() => { window._fn.setBackendOverride('testnet', 'http://localhost:9/api'); window._fn.updateBackendSummary(); }")
    page.wait_for_timeout(1000)  # its 700 ms run out behind the dialog
    usable()
    r = page.evaluate("""async () => { const b = document.getElementById('broadcastTx'), was = [b.textContent, b.disabled];
      document.getElementById('dialogNo').click(); const from = performance.now(), held = b.disabled; b.click();
      while (b.disabled && performance.now() - from < 10000) await new Promise(r => setTimeout(r, 5));
      return { was, held, ms: performance.now() - from, label: b.textContent }; }""")
    test("a new destination behind a dialog: Broadcast is held for 700 ms again after the dialog has closed", r["was"] == ["Send now via your node", False]
         and r["held"] and 690 <= r["ms"] < 10000 and r["label"] == "Send now via your node" and posts == [], f"{r} {posts}")

    # ----------------------------------------------------------
    section("Dialogs G. Small screen, old browser, keys")
    # ----------------------------------------------------------
    page = open_page(viewport={"width": 360, "height": 640})
    page.evaluate("() => { window._fn.ask(('txid ' + 'ab'.repeat(32) + ':0\\n').repeat(60), 'Sign anyway', 'Go back'); }")
    page.wait_for_timeout(100)
    r = page.evaluate("""() => { const box = id => { const r = document.getElementById(id).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom, r.height]; };
      const t = document.getElementById('dialogText'), d = document.getElementById('pageDialog');
      return { yes: box('dialogYes'), no: box('dialogNo'), dialog: box('pageDialog'), scrolls: t.scrollHeight > t.clientHeight + 100,
        wide: t.scrollWidth > t.clientWidth || d.scrollWidth > d.clientWidth || document.documentElement.scrollWidth > innerWidth, html: t.children.length }; }""")
    test("a long text on 360 x 640: both buttons are on the screen, 44 px high, the yes button on top, and only the text scrolls",
         all(b[0] >= 0 and b[1] >= 0 and b[2] <= 360 and b[3] <= 640 for b in (r["yes"], r["no"], r["dialog"])) and r["yes"][4] >= 44
         and r["no"][4] >= 44 and r["yes"][3] <= r["no"][1] and r["scrolls"] and not r["wide"], f"{r}")
    page.click("#dialogYes")
    page.evaluate("() => { window._fn.tell('<img src=x onerror=alert(1)> <b>bold</b>'); }")
    test("text is never read as HTML", page.evaluate("() => document.getElementById('dialogText').children.length") == 0)
    page.click("#dialogNo")

    # No showModal: the browser's own dialogs, with the buttons named in the text.
    old = browser.new_context().new_page()
    native = []
    old.on("dialog", lambda d: (native.append((d.type, d.message)), d.accept()))
    old.add_init_script("window.__TEST_MODE__ = true; delete HTMLDialogElement.prototype.showModal;")
    old.route("**/*", route)
    old.goto(base)
    old.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
    got = old.evaluate("async () => [await window._fn.ask('A question?', 'Sign anyway', 'Go back'), await window._fn.tell('A message.')]")
    test("a browser without showModal falls back to its own dialogs", got[0] is True and native ==
         [("confirm", "A question?\n\nOK: Sign anyway. Cancel: Go back."), ("alert", "A message.")], f"{got} {native}")
    old.context.close()

    # Every message of Create, Combine and a failed signing with a key in the form
    said = []
    page = open_page(handler=lambda d: (said.append(d.message), d.accept()))
    wifs = page.evaluate("() => { window.W = T.key('p2wpkh'); T.form([[W, true]]); document.getElementById('feeRate').value = '1200'; return [W.kp.toWIF()]; }")
    page.click("#createPsbt")
    page.evaluate("() => { T.form([[W, true]]); document.querySelector('.output-address').value = W.kp.toWIF(); }")
    page.click("#createPsbt")
    page.evaluate("() => { T.form([[W, true]]); const f = document.querySelector('#utxoContainer .script-input') || document.querySelectorAll('#utxoContainer input')[3]; f.value = T.key('p2wpkh').spk; }")
    page.click("#createPsbt")
    page.wait_for_timeout(300)
    test("no private key is ever in a dialog", len(said) >= 3 and not any(w in m for w in wifs for m in said), f"{said}")
    test("no uncaught error or rejected promise in any of these pages", errors == [], f"{errors}")
    page.context.close()


# Groups that share nothing with the rest of main(), so run_all.py runs them side by side:
# --part <name> runs one of them, --part base everything else, no argument all of it.
PARTS = {"signing": signing_sections, "large": large_sections, "clicks": click_sections, "backend": backend_sections,
         "dialogs": dialog_sections}


def main():
    global _fail
    part = sys.argv[sys.argv.index("--part") + 1] if "--part" in sys.argv else None
    if part not in (None, "base", *PARTS):
        sys.exit(f"unknown part {part}; known: base, {', '.join(PARTS)}")
    port = free_port()
    os.chdir(_ROOT)
    httpd = start_http(port)
    base = f"http://127.0.0.1:{port}/index.html"
    dialogs: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            if part in PARTS:
                PARTS[part](browser, base)
                browser.close()
                return suite_finish(_pass, _fail, _failures)
            page = browser.new_context().new_page()
            page.add_init_script("window.__TEST_MODE__ = true;")
            on_dialog(page, lambda d: (dialogs.append(d.message), d.accept()))
            page.goto(base)
            page.wait_for_function("() => window._fn !== undefined", timeout=20000)
            page.evaluate(
                "() => { document.getElementById('network').value = 'testnet'; }"
            )

            # ----------------------------------------------------------
            section("H2. WIF not stored in DOM attributes")
            # ----------------------------------------------------------
            r = page.evaluate(
                f"""() => {{
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.fromWIF('{TESTNET_WIF}', net);
                  const p2w = window._bitcoin.payments.p2wpkh({{
                    pubkey: window._Buffer.from(kp.publicKey), network: net }});
                  const spk = window._Buffer.from(p2w.output).toString('hex');
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('aa'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  return {{
                    attr: row.getAttribute('data-wif'),
                    hasGetter: typeof window._fn.getRowWif === 'function',
                    viaApi: window._fn.getRowWif ? window._fn.getRowWif(row) : null,
                    allHave: window._fn.allUtxosHaveWif(),
                  }};
                }}"""
            )
            test("getRowWif test hook exists", r["hasGetter"] is True)
            test(
                "data-wif attribute is absent after WIF accept",
                r["attr"] in (None, ""),
                f"attr={r['attr']!r}",
            )
            test(
                "WIF still available via getRowWif for signing",
                r["viaApi"] == TESTNET_WIF or (r["allHave"] is True and r["hasGetter"]),
                f"got {r!r}",
            )
            test("allUtxosHaveWif still true without data-wif attr", r["allHave"] is True)

            # Manual WIF field path
            r2 = page.evaluate(
                """() => {
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addInput();
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const wif = kp.toWIF();
                  const input = row.querySelector('.wif-key');
                  input.value = wif;
                  input.dispatchEvent(new Event('input', { bubbles: true }));
                  return {
                    attr: row.getAttribute('data-wif'),
                    viaApi: window._fn.getRowWif(row),
                    matches: window._fn.getRowWif(row) === wif,
                  };
                }"""
            )
            test("manual WIF entry does not set data-wif", r2["attr"] in (None, ""))
            test("manual WIF entry stored in getRowWif", r2["matches"] is True, f"{r2}")
            cleared = page.evaluate(
                """() => {
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  const clearBtn = row.querySelector('.wif-clear');
                  const input = row.querySelector('.wif-key');
                  return {
                    hasClear: !!clearBtn,
                    inputType: input ? input.type : null,
                    before: window._fn.getRowWif(row),
                  };
                }"""
            )
            test("manual WIF field is type=password", cleared.get("inputType") == "password", f"{cleared}")
            test("Clear key control exists after accept", cleared.get("hasClear") is True, f"{cleared}")
            page.evaluate(
                """() => {
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  row.querySelector('.wif-clear').click();
                }"""
            )
            after = page.evaluate(
                """() => {
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  return {
                    wif: window._fn.getRowWif(row),
                    hasMarker: row.hasAttribute('data-has-wif'),
                    toggle: (row.querySelector('.wif-toggle') || {}).textContent || '',
                  };
                }"""
            )
            test("Clear key removes WeakMap WIF", after.get("wif") in ("", None), f"{after}")
            test("Clear key removes data-has-wif marker", after.get("hasMarker") is False, f"{after}")
            test(
                "Clear key drops accepted checkmark in toggle",
                "\u2714" not in after.get("toggle", ""),
                f"{after}",
            )
            app_src_h2 = open(os.path.join(_ROOT, "app.js"), encoding="utf-8").read()
            test(
                "create path keeps WIFs until broadcast (re-sign friendly)",
                "Keep WIFs until broadcast" in app_src_h2 or "adjust fee and re-sign" in app_src_h2,
            )
            refuse = page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const good = window._ECPair.makeRandom({ network: net });
                  const bad = window._ECPair.makeRandom({ network: net });
                  const xonly = window._fn.toXOnly(window._Buffer.from(good.publicKey));
                  const p2tr = window._bitcoin.payments.p2tr({ internalPubkey: xonly, network: net });
                  const spk = window._Buffer.from(p2tr.output).toString('hex');
                  const utxos = [{
                    txid: 'cd'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk,
                  }];
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey),
                    network: net }).address;
                  const psbt = window._fn.createPsbtFromInputs(
                    utxos, [{ address: dest, value: 90000 }], 0, '');
                  let threw = false, msg = '';
                  try {
                    window._fn.signInputWithWif(psbt, 0, bad.toWIF(), net);
                  } catch (e) {
                    threw = true; msg = String(e.message || e);
                  }
                  return {
                    missingInternal: !psbt.data.inputs[0].tapInternalKey,
                    threw, msg,
                  };
                }"""
            )
            test(
                "signing without tapInternalKey refuses WIF that does not match script",
                refuse.get("threw") is True and "correspond" in refuse.get("msg", "").lower(),
                f"{refuse}",
            )

            # ----------------------------------------------------------
            section("M7. HTML escaping / no raw interpolation XSS sink")
            # ----------------------------------------------------------
            # Hostile address-like string with HTML — should not create elements
            evil = '<img src=x onerror=window.__xss=1>tb1qtest'
            page.evaluate(
                f"""() => {{
                  window.__xss = 0;
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('cc'.repeat(32), 0, 1, '0014'+'ab'.repeat(20), {evil!r});
                }}"""
            )
            xss = page.evaluate("() => window.__xss")
            img = page.evaluate(
                "() => document.querySelector('#utxoContainer img[src=\"x\"]') !== null"
            )
            test("addFetchedInput does not inject HTML from address", xss == 0 and img is False)
            xss2 = page.evaluate(
                """() => {
                  window.__xss2 = 0;
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addInput(null, '"><img src=x onerror=window.__xss2=1>', 0, 1,
                    '0014' + 'aa'.repeat(20));
                  return {
                    xssFired: !!window.__xss2,
                    hasImg: !!document.querySelector('#utxoContainer img'),
                    escapeFn: typeof window._fn.escapeHtml === 'function',
                  };
                }"""
            )
            test("escapeHtml helper is available", xss2.get("escapeFn") is True)
            test(
                "addInput does not inject HTML from txid",
                xss2.get("hasImg") is False and xss2.get("xssFired") is False,
                f"{xss2}",
            )

            # ----------------------------------------------------------
            section("H4. Intent integrity on combine / foreign raw tx")
            # ----------------------------------------------------------
            dialogs.clear()
            page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const other = window._ECPair.makeRandom({ network: net });
                  const p2w = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(kp.publicKey), network: net });
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(other.publicKey), network: net }).address;
                  const evilDest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey),
                    network: net }).address;
                  const spk = window._Buffer.from(p2w.output).toString('hex');
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('dd'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
                  document.getElementById('outputContainer').innerHTML = '';
                  window._fn.addOutput(null, dest, 90000);
                  document.getElementById('feeRate').value = '700';
                  // Create intent
                  const utxos = [{ txid: 'dd'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }];
                  const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
                  window._fn.freezeIntentFromPsbt(psbt);
                  // Foreign finalized-looking raw tx paying evilDest — build via bitcoinjs
                  const tx = new window._bitcoin.Transaction();
                  tx.version = 2;
                  tx.addInput(window._Buffer.from('ee'.repeat(32), 'hex'), 0);
                  tx.addOutput(window._bitcoin.address.toOutputScript(evilDest, net), 90000n);
                  window.__evilTxHex = tx.toHex();
                  window.__dest = dest;
                  window.__evilDest = evilDest;
                }"""
            )
            has_freeze = page.evaluate("() => typeof window._fn.freezeIntentFromPsbt === 'function'")
            has_check = page.evaluate("() => typeof window._fn.assertMatchesIntent === 'function'")
            test("freezeIntentFromPsbt hook exists", has_freeze is True)
            test("assertMatchesIntent hook exists", has_check is True)

            mismatch = page.evaluate(
                """() => {
                  try {
                    return window._fn.assertMatchesIntent(window.__evilTxHex);
                  } catch (e) {
                    return { ok: false, error: String(e.message || e) };
                  }
                }"""
            )
            test(
                "assertMatchesIntent rejects foreign destinations when intent is set",
                mismatch and mismatch.get("ok") is False,
                f"got {mismatch!r}",
            )

            # No-intent path: must require confirmation listing amounts (not silent accept)
            page.evaluate("() => window._fn.clearIntent()")
            dialogs.clear()
            page.evaluate(
                """() => {
                  // Simulate raw-tx QR acceptance path helper
                  window._fn.acceptFinalTxHex(window.__evilTxHex, { fromScan: true });
                }"""
            )
            page.wait_for_timeout(300)
            joined = "\n".join(dialogs)
            test(
                "raw tx without session intent prompts confirmation of destinations",
                any(k in joined.lower() for k in ("confirm", "destination", "output", "amount", "verify")),
                f"dialogs={dialogs!r}",
            )

            # Undecodable hex must be rejected (no blind confirmation).
            dialogs.clear()
            rejected = page.evaluate(
                """() => window._fn.acceptFinalTxHex('deadbeef', { fromScan: true })"""
            )
            page.wait_for_timeout(200)
            joined = "\n".join(dialogs).lower()
            test("undecodable hex is rejected", rejected is False)
            test(
                "undecodable hex alert mentions decode (no blind continue)",
                "decode" in joined or "could not" in joined,
                f"dialogs={dialogs!r}",
            )
            test(
                "undecodable hex does not offer blind continue",
                "trust this qr" not in joined and "hex prefix" not in joined,
                f"dialogs={dialogs!r}",
            )

            # Full intent: input substitution (same outs, different inputs) must fail.
            page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.fromWIF(
                    'cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK', net);
                  const other = window._ECPair.makeRandom({ network: net });
                  const p2w = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(kp.publicKey), network: net });
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(other.publicKey), network: net }).address;
                  const spk = window._Buffer.from(p2w.output).toString('hex');
                  const utxos = [{ txid: 'aa'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }];
                  const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
                  window._fn.freezeIntentFromPsbt(psbt);
                  // Same outputs, different input outpoint → fee/input theft vector
                  const alt = window._fn.createPsbtFromInputs(
                    [{ txid: 'bb'.repeat(32), vout: 1, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }],
                    [{ address: dest, value: 90000 }], 0, '');
                  window.__altPsbtHex = alt.toHex();
                  window.__snap = window._fn.intentSnapshot;
                }"""
            )
            inp_mismatch = page.evaluate(
                "() => window._fn.assertMatchesIntent(window.__altPsbtHex)"
            )
            test(
                "assertMatchesIntent rejects input outpoint substitution",
                inp_mismatch and inp_mismatch.get("ok") is False,
                f"got {inp_mismatch!r}",
            )
            snap = page.evaluate("() => window.__snap")
            test(
                "intent snapshot includes inputs, version, locktime",
                isinstance(snap, dict)
                and "inputs" in snap
                and "version" in snap
                and "locktime" in snap
                and "outs" in snap,
                f"got {snap!r}",
            )

            # ----------------------------------------------------------
            section("L1. postMessage: height only from our frames; load checks source")
            # ----------------------------------------------------------
            # Offline bootstrap is in build-offline.py; verify source contains the check.
            offline_src = open(os.path.join(_ROOT, "tools", "build-offline.py"), encoding="utf-8").read()
            test(
                "offline decoder bootstrap ignores non-parent sources",
                "e.source" in offline_src and "parent" in offline_src,
            )
            app_src = open(os.path.join(_ROOT, "app.js"), encoding="utf-8").read()
            test(
                "height listener still verifies e.source === frame.contentWindow",
                "contentWindow === e.source" in app_src or "e.source ===" in app_src,
            )

            # ----------------------------------------------------------
            section("Issue #1. Taproot inputs carry untweaked internal key + derivation")
            # ----------------------------------------------------------
            tap = page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const xonly = window._fn.toXOnly(window._Buffer.from(kp.publicKey));
                  const p2tr = window._bitcoin.payments.p2tr({ internalPubkey: xonly, network: net });
                  const spk = window._Buffer.from(p2tr.output).toString('hex');
                  const pub = window._Buffer.from(kp.publicKey).toString('hex');
                  const utxos = [{
                    txid: 'ff'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk,
                    wif: kp.toWIF(),
                    xfp: 'aabbccdd',
                    derivationPath: "m/86'/1'/0'/0/0",
                    pubkey: pub,
                  }];
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey),
                    network: net }).address;
                  const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
                  const inp = psbt.data.inputs[0];
                  const internal = inp.tapInternalKey ? window._Buffer.from(inp.tapInternalKey).toString('hex') : null;
                  const expected = window._Buffer.from(xonly).toString('hex');
                  // Must NOT equal the tweaked output key in the scriptPubKey
                  const tweaked = spk.slice(4); // 64 hex after 5120
                  return {
                    hasInternal: !!internal,
                    internalMatchesUntweaked: internal === expected,
                    notTweakedOutputKey: internal !== tweaked,
                    hasTapBip32: !!(inp.tapBip32Derivation && inp.tapBip32Derivation.length),
                    path: inp.tapBip32Derivation && inp.tapBip32Derivation[0] && inp.tapBip32Derivation[0].path,
                  };
                }"""
            )
            test("taproot input has tapInternalKey", tap["hasInternal"] is True, f"{tap}")
            test("tapInternalKey is untweaked (not scriptPubKey key)", tap["internalMatchesUntweaked"] and tap["notTweakedOutputKey"])
            test("taproot input has tapBip32Derivation when xfp/path/pubkey known", tap["hasTapBip32"] is True)
            test("tapBip32Derivation path preserved", tap["path"] == "m/86'/1'/0'/0/0", f"{tap.get('path')}")

            # ----------------------------------------------------------
            section("Issue #2. Output derivation only when genuinely known")
            # ----------------------------------------------------------
            out = page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const xonly = window._fn.toXOnly(window._Buffer.from(kp.publicKey));
                  const p2tr = window._bitcoin.payments.p2tr({ internalPubkey: xonly, network: net });
                  const spk = window._Buffer.from(p2tr.output).toString('hex');
                  const pub = window._Buffer.from(kp.publicKey).toString('hex');
                  const changePath = "m/86'/1'/0'/1/3";
                  const utxos = [{
                    txid: '11'.repeat(32), vout: 0, value: 200000, scriptPubKey: spk,
                    wif: kp.toWIF(), xfp: 'aabbccdd',
                    derivationPath: "m/86'/1'/0'/0/0", pubkey: pub,
                  }];
                  // Output pays back to same taproot address with known derivation
                  const outputs = [{
                    address: p2tr.address, value: 90000,
                    xfp: 'aabbccdd', derivationPath: changePath, pubkey: pub,
                  }];
                  const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, '');
                  const o0 = psbt.data.outputs[0];
                  const hasTap = !!(o0.tapBip32Derivation && o0.tapBip32Derivation.length);
                  const hasLegacy = !!(o0.bip32Derivation && o0.bip32Derivation.length);
                  // Output without derivation must stay bare
                  const bare = window._fn.createPsbtFromInputs(
                    utxos, [{ address: p2tr.address, value: 90000 }], 0, '');
                  const b0 = bare.data.outputs[0];
                  const bareClean = !(b0.tapBip32Derivation && b0.tapBip32Derivation.length)
                    && !(b0.bip32Derivation && b0.bip32Derivation.length);
                  const outInternal = o0.tapInternalKey
                    ? window._Buffer.from(o0.tapInternalKey).toString('hex') : null;
                  const expectedInternal = window._Buffer.from(xonly).toString('hex');
                  // Wrong pubkey must not attach anything
                  const wrong = window._fn.createPsbtFromInputs(utxos, [{
                    address: p2tr.address, value: 90000,
                    xfp: 'aabbccdd', derivationPath: changePath,
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey).toString('hex'),
                  }], 0, '');
                  const w0 = wrong.data.outputs[0];
                  const wrongBare = !(w0.tapBip32Derivation && w0.tapBip32Derivation.length)
                    && !w0.tapInternalKey;
                  return {
                    hasTap, hasLegacy, bareClean,
                    path: hasTap ? o0.tapBip32Derivation[0].path : null,
                    hasOutInternal: !!outInternal,
                    outInternalMatches: outInternal === expectedInternal,
                    wrongBare,
                  };
                }"""
            )
            test("known output derivation attached as tapBip32Derivation", out["hasTap"] is True, f"{out}")
            test("taproot output also carries tapInternalKey", out["hasOutInternal"] is True, f"{out}")
            test("output tapInternalKey is untweaked internal", out["outInternalMatches"] is True, f"{out}")
            test("output path matches provided change path", out["path"] == "m/86'/1'/0'/1/3", f"{out}")
            test("output without known derivation stays bare (no fabrication)", out["bareClean"] is True)
            test("mismatched output pubkey attaches nothing", out["wrongBare"] is True, f"{out}")

            # ----------------------------------------------------------
            section("M6. Prev-tx hash check + UTXO shape validation + trust docs")
            # ----------------------------------------------------------
            m6 = page.evaluate(
                """() => {
                  const v = window._fn.validateUtxoShape;
                  let bad = null;
                  try { v({ txid: 'zz', vout: 0, value: 1 }); } catch (e) { bad = String(e.message||e); }
                  let good = null;
                  try {
                    good = v({ txid: 'ab'.repeat(32), vout: 1, value: 12345 });
                  } catch (e) { good = { err: String(e.message||e) }; }
                  const src = String(window._fn.fetchRawTx);
                  return {
                    badMsg: bad,
                    goodOk: good && good.txid === 'ab'.repeat(32) && good.vout === 1 && good.value === 12345,
                    fetchChecksHash: src.includes('hash mismatch') || src.includes('getId'),
                  };
                }"""
            )
            test(
                "validateUtxoShape rejects invalid txid",
                m6.get("badMsg") and "txid" in m6["badMsg"].lower(),
                f"{m6}",
            )
            test("validateUtxoShape accepts well-formed UTXO", m6.get("goodOk") is True, f"{m6}")
            test(
                "fetchRawTx verifies previous-tx hash against requested txid",
                m6.get("fetchChecksHash") is True,
                f"{m6}",
            )
            app_m6 = open(os.path.join(_ROOT, "app.js"), encoding="utf-8").read()
            test(
                "fetchRawTx compares parsed.getId() to requested txid",
                "parsed.getId()" in app_m6 and "Previous-tx hash mismatch" in app_m6,
            )
            readme = open(os.path.join(_ROOT, "README.md"), encoding="utf-8").read().lower()
            test(
                "README documents explorer/backend trust / privacy threat model",
                ("threat" in readme or "trust" in readme)
                and ("mempool" in readme)
                and ("utxo" in readme or "address" in readme),
            )

            for run_part in PARTS.values() if part is None else ():
                run_part(browser, base)

            section("Every part of this suite runs on GitHub and in run_all.py")
            from run_all import SECURITY_PARTS
            ci = open(os.path.join(_ROOT, ".github/workflows/ci.yml")).read()
            test("run_all.py has every part", set(SECURITY_PARTS) == {"base", *PARTS}, f"{SECURITY_PARTS}")
            test("ci.yml has every part", all(f"security-{name}" in ci for name in SECURITY_PARTS))

            # ----------------------------------------------------------
            section("Donation / tip address: ByteApps mainnet destination")
            # ----------------------------------------------------------
            BYTEAPPS = "bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f"
            LEGACY = "bc1qrfagrsfrm8erdsmrku3fgq5yc573zyp2q3uje8"
            # Source files that must carry the ByteApps address (and not the legacy one).
            tip_sources = [
                "app.js",
                "index.html",
                "donate.html",
                "donate.js",
                "README.md",
            ]
            for rel in tip_sources:
                text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
                test(f"{rel} contains ByteApps tip/donation address", BYTEAPPS in text)
                test(f"{rel} does not contain legacy tip/donation address", LEGACY not in text)
            # Condensed / substring forms of the legacy address must also be gone.
            legacy_fragments = ("rfagrsfrm8erd", "qrfagrsfrm", "q3uje8")
            for rel in tip_sources:
                text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
                for frag in legacy_fragments:
                    test(f"{rel} has no legacy fragment {frag!r}", frag not in text)
            # Gift Paper Wallet note applied only to the old address — must be gone.
            donate_html = open(os.path.join(_ROOT, "donate.html"), encoding="utf-8").read()
            readme_raw = open(os.path.join(_ROOT, "README.md"), encoding="utf-8").read()
            test(
                "donate.html has no Bitcoin Gift Paper Wallet generation note",
                "Gift Paper Wallet" not in donate_html and "generated-with" not in donate_html,
            )
            test(
                "README has no Bitcoin Gift Paper Wallet generation note for tip address",
                "Gift Paper Wallet" not in readme_raw,
            )
            # Live donation page: address display + bitcoin: URI.
            # `base` is .../index.html — do not append relative paths to it.
            root = f"http://127.0.0.1:{port}"
            page.goto(f"{root}/donate.html", wait_until="domcontentloaded", timeout=15000)
            time.sleep(0.4)
            donate_addr = page.evaluate(
                "() => (document.getElementById('addressDisplay') || {}).textContent || ''"
            )
            donate_addr = donate_addr.strip()
            test("donate page shows ByteApps address", donate_addr == BYTEAPPS, f"got {donate_addr!r}")
            href = page.evaluate(
                """() => {
                  const a = document.querySelector('a[href^="bitcoin:"]');
                  return a ? a.getAttribute('href') : '';
                }"""
            )
            test(
                "donate page bitcoin: URI uses ByteApps address",
                href == f"bitcoin:{BYTEAPPS}",
                f"got {href!r}",
            )
            # Tip panel on main page must show ByteApps on mainnet with 0.99% still default-on.
            page.goto(base, wait_until="domcontentloaded", timeout=15000)
            page.wait_for_function("() => window._fn !== undefined", timeout=20000)
            time.sleep(0.3)
            page.select_option("#network", "mainnet")
            time.sleep(0.3)
            tip_val = page.evaluate("() => document.getElementById('tipAddress').value")
            test("index tipAddress input is ByteApps mainnet address", tip_val == BYTEAPPS, f"got {tip_val!r}")
            active_pct = page.evaluate(
                """() => {
                  const btn = document.querySelector('.tip-preset.active');
                  return btn ? btn.dataset.pct : null;
                }"""
            )
            test("default tip preset remains 0.99% after address migration", active_pct == "0.99",
                 f"got {active_pct}")

            browser.close()
    except Exception:
        traceback.print_exc()
        _fail += 1
        _failures.append("uncaught exception")
    finally:
        httpd.shutdown()

    suite_finish(_pass, _fail, _failures)


if __name__ == "__main__":
    main()
