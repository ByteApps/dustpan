#!/usr/bin/env python3
"""Browser security hardening tests (H2, H4, M7, L1, issues #1/#2).

These assert post-hardening behavior. Against unfixed main they must fail.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import sys
import threading
import time
import traceback

from playwright.sync_api import sync_playwright

from _suite_exit import finish as suite_finish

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
    const kp = window._ECPair.makeRandom({ network: net });
    const pubkey = B.from(kp.publicKey);
    const wpkh = btc.payments.p2wpkh({ pubkey, network: net });
    const pay = type === 'p2wpkh' ? wpkh
      : type === 'p2sh-p2wpkh' ? btc.payments.p2sh({ redeem: wpkh, network: net })
      : type === 'p2pkh' ? btc.payments.p2pkh({ pubkey, network: net })
      : btc.payments.p2tr({ internalPubkey: F.toXOnly(pubkey), network: net });
    const prev = new btc.Transaction();
    prev.version = 2;
    prev.addInput(B.alloc(32, n++), 0);
    prev.addOutput(pay.output, 100000n);
    return { type, kp, pubkey, pay, address: pay.address, spk: hex(pay.output),
             redeem: type === 'p2sh-p2wpkh' ? B.from(wpkh.output) : null, prev, txid: prev.getId(), vout: 0 };
  };
  T.addRow = (k, wif) => F.addFetchedInput(k.txid, 0, 100000, k.spk, k.address, null, wif ? k.kp.toWIF() : null);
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
  T.form = (rows, value) => {
    F.resetAll();
    document.getElementById('utxoContainer').innerHTML = '';
    document.getElementById('outputContainer').innerHTML = '';
    document.querySelector('.tip-preset[data-pct="0"]').click();
    rows.forEach(([k, wif]) => T.addRow(k, wif));
    T.dest = T.key('p2wpkh').address;
    F.addOutput(null, T.dest, value || 90000);
    document.getElementById('feeRate').value = '1';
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
    state = {"tip": 900000, "accept": True, "posts": [], "utxos": {}}
    dialogs: list[tuple[str, str]] = []
    page = browser.new_context().new_page()
    page.add_init_script("window.__TEST_MODE__ = true;")

    def on_dialog(d):
        dialogs.append((d.type, d.message))
        d.accept() if state["accept"] else d.dismiss()

    page.on("dialog", on_dialog)

    def route(rt, req):
        """Hermetic: only the local static server is real."""
        url = req.url
        if req.method == "POST" and url.endswith("/tx"):
            state["posts"].append(req.post_data)
            return rt.fulfill(status=200, content_type="text/plain", body="ab" * 32)
        if url.endswith("/blocks/tip/height"):
            return rt.fulfill(status=200, content_type="text/plain", body=str(state["tip"]))
        if "/address/" in url and url.endswith("/utxo"):
            addr = url.split("/address/")[1].split("/")[0]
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
            ok = all(r[p] and f"input 0 ({r['outpoint']})" in r[p] and FLAGS[r["t"]] in r[p]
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
                      f" T.form({rows_js}); }}", [kind])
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
             name in text() and outpoint in text() and "input 0" in text() and final_hex() is None, text())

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
                 calls == 0 and "input 1" in text() and "ANYONECANPAY" in text() and final_hex() is None,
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
         "Not broadcasting" in text() and "ANYONECANPAY" in text() and state["posts"] == [], text())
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
    page.fill("#feeRate", "1")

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
    CHANGED = "The form changed after you clicked Create"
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
             ready and len(confirms()) == 1 and CHANGED in text() and f"{dest} = 90000 sats" in text()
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
         len(confirms()) == 1 and f"= {before} sats" in text(), f"{before} {dialogs}")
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
        page.fill("#feeRate", "1")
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
    sends = f"{page.evaluate('() => T.dest')} = 90000 sats"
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
    page.context.close()


def main():
    global _fail
    port = free_port()
    os.chdir(_ROOT)
    httpd = start_http(port)
    base = f"http://127.0.0.1:{port}/index.html"
    dialogs: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context().new_page()
            page.add_init_script("window.__TEST_MODE__ = true;")
            page.on("dialog", lambda d: (dialogs.append(d.message), d.accept()))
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
                  document.getElementById('feeRate').value = '1';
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

            signing_sections(browser, base)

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
