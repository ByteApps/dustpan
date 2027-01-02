    // SUPPLY CHAIN: this page handles WIF private keys, so it never imports
    // library code from a CDN at load time. All dependencies below come from
    // vendor/deps.js — a single local, auditable bundle built only from
    // hash-pinned npm tarballs (vendor/pins.json) by tools/vendor-deps.py.
    // `tools/vendor-deps.py --verify` re-checks every tarball hash against
    // vendor/pins.json and rebuilds the bundle byte-for-byte to prove it
    // matches those pins; tools/audit-vendor.py is a separate pattern scan of
    // the built bundle for network/exfil/dynamic-code primitives (fetch,
    // eval, Function, etc.) — neither one diffs the bundle against its
    // vendored source. To upgrade a dependency, run `python3
    // tools/vendor-deps.py --bump pkg@version` and rerun the unit suite —
    // never add a CDN import here.
    const { Buffer, bitcoin, ecc, BIP32Factory, ECPairFactory, bs58check, splitQRs, joinQRs, jsQR } = window.__vendor;
    window.Buffer = Buffer;
    bitcoin.initEccLib(ecc);
    const bip32 = BIP32Factory(ecc);
    const ECPair = ECPairFactory(ecc);
    let finalPsbt = null;
    let finalTxHex = null;
    let lastPsbt = null;
    // Frozen Create-step intent: list of {scriptHex, value} for the outputs the
    // user built. Combine / raw-tx scan must match this when present (H4).
    let intentSnapshot = null;
    // The form as it was at Create (see formState), to notice later edits.
    let createdForm = null;
    let previousNetwork = document.getElementById('network').value;

    // Bumped whenever the page is reset or the network changes. An address/WIF/
    // xpub lookup still running then must not add its rows (or a WIF) to the
    // new page: see beginLookup(). Create and the PSBT file reader compare it too.
    let pageSession = 0;
    let sessionStop = new AbortController();  // aborted at the same moment
    function endPageSession() {
      pageSession++;
      endRemovalUndo();
      sessionStop.abort();
      sessionStop = new AbortController();
      for (const stop of [stopQrScanner, stopFetchQrScanner]) {
        // The caller goes on to clear keys and transactions, whatever a camera does.
        try { stop(); } catch (e) { console.error('Stopping a scanner failed:', e && e.name); }
      }
      outputVsizes.clear();
      // An open question was about the old page: the answer is no. Messages stay. From the
      // end, so that none of them is shown first.
      for (const item of [...dialogQueue].reverse().filter(item => item.yes)) {
        try { finishDialog(item, false); } catch (e) { console.error('Closing a question failed:', e && e.name); }
      }
    }

    // ---------------- Questions and messages ----------------
    // The page's own confirm() and alert(). Unlike those they do not stop the page: lookups
    // and timers go on, so a question is a wait like any other. After the last one, make
    // sure with stopIfChanged() that nothing has changed, then act without another wait.
    const pageDialog = document.getElementById('pageDialog');
    const dialogYes = document.getElementById('dialogYes'), dialogNo = document.getElementById('dialogNo');
    const dialogQueue = [];  // { text, yes, no, resolve, shown }; the first one is on the screen
    let asking = 0;          // how many askAll() are running

    // A message with one button. Nothing has to wait for it.
    function tell(text) { return openDialog({ text, no: 'OK' }); }

    // Resolves to true only after a click on the button named `yes`. Escape, the back
    // gesture and the end of the page session mean no.
    function ask(text, yes, no) { return openDialog({ text, yes, no }); }

    function openDialog(item) {
      if (!pageDialog.showModal) {  // a very old browser
        return Promise.resolve(item.yes ? confirm(`${item.text}\n\nOK: ${item.yes}. Cancel: ${item.no}.`) : void alert(item.text));
      }
      return new Promise(resolve => {
        dialogQueue.push({ ...item, resolve });
        if (dialogQueue.length === 1) showDialog();
      });
    }

    // Shows the first one. What cannot be shown must not hold up the rest, and is never a yes.
    function showDialog() {
      const box = document.getElementById('dialogText');
      while (dialogQueue.length) {
        const { text, yes, no, resolve } = dialogQueue[0];
        try {
          box.textContent = text;
          dialogYes.hidden = !yes;
          dialogYes.textContent = yes || '';
          dialogNo.textContent = no;
          pageDialog.showModal();
          dialogNo.focus({ preventScroll: true });
          pageDialog.scrollTop = box.scrollTop = 0;  // with very large text the dialog scrolls too
          holdDialogButtons();
          return;
        } catch (e) {
          console.error('A dialog could not be shown:', e && e.name);  // never its text
          dialogQueue.shift();
          box.textContent = '';
          resolve(false);
          try { pageDialog.close(); } catch { /* it never opened */ }
        }
      }
    }

    // Neither button answers before the dialog has been on the screen for a moment: see
    // lookFirst(). The safe one keeps the focus, which a disabled button cannot have.
    function holdDialogButtons() {
      const item = dialogQueue[0];
      const update = () => {
        if (item !== dialogQueue[0]) return;
        const held = performance.now() < item.shown.from;
        dialogYes.disabled = held;
        dialogNo.setAttribute('aria-disabled', held);
      };
      item.shown = lookFirst(update, (window.__TEST_MODE__ && window.__DIALOG_WAIT_MS__) || LOOK_FIRST_MS);
      update();
    }

    function finishDialog(item, yes) {
      if (!dialogQueue.includes(item)) return;
      const onScreen = item === dialogQueue[0];
      dialogQueue.splice(dialogQueue.indexOf(item), 1);
      try {
        if (onScreen) {
          document.getElementById('dialogText').textContent = '';
          pageDialog.close();
          // The Broadcast button may be where the second click of a double-click lands.
          if (finalTxHex) finalTransactionShown();
        }
      } finally {  // whatever fails, someone waits for this answer and for the next dialog
        item.resolve(yes);
        if (onScreen) showDialog();
      }
    }

    function answerDialog(event, yes) {
      if (dialogQueue.length && !madeTooEarly(event, dialogQueue[0].shown)) finishDialog(dialogQueue[0], yes);
    }
    dialogYes.addEventListener('click', (e) => answerDialog(e, true));
    dialogNo.addEventListener('click', (e) => answerDialog(e, false));
    // Escape and the back gesture wait as long as the buttons do.
    pageDialog.addEventListener('cancel', (e) => {
      if (dialogQueue.length && madeTooEarly(e, dialogQueue[0].shown)) e.preventDefault();
    });
    // Chrome closes a dialog without asking (no `cancel`, or one that cannot be prevented) when
    // the user has not clicked or typed since it opened. Closed too early, it was not read: it is
    // shown again, and its time starts again. After a click this event comes late, when the next
    // dialog may be open already.
    pageDialog.addEventListener('close', (e) => {
      if (pageDialog.open || !dialogQueue.length) return;
      if (madeTooEarly(e, dialogQueue[0].shown)) showDialog();
      else finishDialog(dialogQueue[0], false);
    });

    // All that a question can be about, to compare before and after it. Keys and PSBTs are
    // compared as they are and never become part of the text. Work in the background goes on
    // meanwhile, so what a lookup changes counts only where the answer depends on it:
    // `about` is 'clear' when only what would be lost matters, 'create' when the form becomes
    // a transaction, and nothing for a transaction that exists already. A new chain tip is no
    // change while the lock time follows it. The coins that Undo can put back are not on the
    // page, so not in here: once back, they are new coins.
    function pageState(about = '') {
      recalcWipeOutput();  // as Create does before reading the outputs
      const field = (id) => document.getElementById(id).value;
      const inputs = gatherInputs();
      const locktime = validateLocktime();
      const line = document.getElementById('broadcastResult').textContent;
      const create = about === 'create';
      const preset = document.querySelector('.fee-preset.active');  // its rate comes with a lookup
      const rate = create || !['', preset && preset.dataset.rate].includes(field('feeRate')) ? field('feeRate') : 'preset';
      return {
        about,
        session: pageSession,
        network: field('network'),
        // null while it is not known where requests go: getMempoolBaseUrl() would throw.
        backend: about === 'clear' || !backendDecided() ? null : getMempoolBaseUrl(),
        unusualRate: create && isUnusualFeeRate(parseFloat(field('feeRate'))),
        told: JSON.stringify([
          field('network'), line === NO_SERVER_ANSWER_BROADCAST ? '' : line,  // that one comes and goes by itself
          inputs.map(({ wif, ...coin }) => coin),
        ].concat(about === 'clear' ? [] : [
          Array.from(document.querySelectorAll('#outputContainer [data-output]'), row => {
            const wipe = row.querySelector('.output-wipe').checked;  // its amount follows the fee rate
            return [row.querySelector('.output-address').value, wipe && !create ? '' : row.querySelector('.output-value').value, wipe];
          }),
          field('tipSats'), field('tipAddress'), rate,
          getLocktimeMode() === 'block' && locktimeAuto ? 'tip' : [locktime, locktimeIsFuture(locktime.value)],
          document.getElementById('softwareSignerOverride').checked,
        ], create ? [inputs.map(u => rawTxCache.has(u.txid))] : [])),
        held: [...inputs.map(u => u.wif), ...psbtAccumulator, intentSnapshot, createdForm, lastPsbt, finalPsbt, finalTxHex],
      };
    }

    function pageChanged(before) {
      const now = pageState(before.about);
      // Another place, or none any more. That it became known is no change: nothing that
      // sends is asked about before that.
      if (before.backend !== null && now.backend !== before.backend) return true;
      if (now.unusualRate && !before.unusualRate) return true;  // Create would have asked about it
      return now.session !== before.session || now.told !== before.told || now.held.length !== before.held.length ||
        !now.held.every((part, i) => part === before.held[i]);
    }

    // True when the page is no longer as it was `before` a question, and then says so.
    // `nothing` begins that sentence: what did not happen.
    function stopIfChanged(before, nothing) {
      if (!pageChanged(before)) return false;
      const what = pageSession !== before.session ? 'the page was reset or the network changed'
        : document.getElementById('network').value === before.network && before.backend !== null && currentBase() !== before.backend ? 'the server under Backend changed' : 'something on the page changed';
      tell(`${nothing}: ${what} ` +
        'while the question was open. Check the page, then try again.');
      return true;
    }

    // Asks [text, yes, no] one after the other. Resolves to true when all were answered with
    // yes, false when the user said no, null when the page changed (told here). While it
    // runs, the page's other buttons do nothing, like the inert page behind the dialog.
    async function askAll(questions, before, nothing) {
      asking++;
      try {
        for (const [text, yes, no] of questions) {
          const answer = await ask(text, yes, no);
          if (!answer && pageSession === before.session) return false;
          if (stopIfChanged(before, nothing)) return null;
        }
        return true;
      } finally {
        asking--;
      }
    }
    // The Create that is running, or null. One left behind by a reset does not
    // block the new page: see updateCreateButton().
    let creating = null;  // { session, progress }
    // The same for a Combine that waits for its button to be painted.
    let combining = null;
    // The coins "Remove the smallest coins" took off the page while Undo is offered,
    // or null: see removeSmallestCoins(). Their keys stay in wifByRow until it ends.
    let removal = null;  // { rows, before, totals }
    let removeOffer = 0;       // the number on that button, 0 while there is none
    let removalSwappedAt = 0;  // when it and Undo last took each other's place
    // What holds the Broadcast button back, see updateBroadcastButton().
    let finalShown = { from: 0 };  // when it may first be used; Infinity: not yet
    let destinationShown = null;   // the broadcastDestination() it was last set for
    let notSentShown = false;      // #broadcastResult has the sentence about a silent server
    const sends = new Set();       // transactions (hex) whose POST is not answered yet
    // TXID -> how many POSTs of it a node may have got: every one but those the server
    // refused itself. Kept across a reset on purpose: a coin can be entered again.
    const sentTxids = new Map();
    let latestLookup = 0;
    const outputVsizes = new Map();  // "network|address" -> vB, see outputVsize()
    // Call before the first await. stale(): the page was reset or the network
    // changed since. cancelled(text): reports it, unless a newer lookup
    // already owns the status line. The network is compared by the select's
    // value; getSelectedNetwork() returns a new object for regtest.
    function beginLookup() {
      const session = pageSession, id = ++latestLookup;
      const network = document.getElementById('network').value;
      return {
        stale: () => pageSession !== session || document.getElementById('network').value !== network,
        cancelled: (text) => {
          if (id === latestLookup) document.getElementById('fetchStatus').textContent = text;
        },
      };
    }
    const LOOKUP_CANCELLED = 'Search cancelled: the page was reset or the network changed while it was running. Nothing was added.';

    // PSBT accumulator for combining file-uploaded and QR-scanned PSBTs
    const psbtAccumulator = [];  // Array of { label: string, source: 'file'|'qr', data: Uint8Array }
    let scannerStream = null;
    let scannerAnimFrame = null;
    let bbqrParts = [];
    const urDecoder = URDecoder.create();

    // Fetch QR scanner (separate from PSBT scanner)
    let fetchScannerStream = null;
    let fetchScannerAnimFrame = null;
    const fetchUrDecoder = URDecoder.create('account');

    // ── display helpers ─────────────────────────────────────────

    // Collapsible-toggle label, with a green check when the row holds the data.
    function setToggleLabel(el, checked, text) {
      el.textContent = text;
      if (!checked) return;
      const mark = document.createElement('span');
      mark.className = 'toggle-check';
      mark.textContent = '\u2714\uFE0E ';  // FE0E: text glyph, so CSS can colour it
      el.prepend(mark);
    }

    // An address as two inline-block halves with nothing between them, so a
    // wrap lands in the middle and never strands a character or two. A half
    // breaks inside itself only when it alone is wider than the line.
    // textContent stays the exact address.
    function setAddress(el, address) {
      const text = String(address || '');
      const mid = Math.ceil(text.length / 2);
      el.replaceChildren(...[text.slice(0, mid), text.slice(mid)].filter(Boolean).map(half => {
        const span = document.createElement('span');
        span.className = 'addr-half';
        span.textContent = half;
        return span;
      }));
    }

    // Show the whole address under its box whenever the box cannot. Measured
    // on a canvas: not every browser reports scrollWidth for an input.
    function syncAddressEcho(input, echo) {
      const style = getComputedStyle(input);
      const ctx = document.createElement('canvas').getContext('2d');
      ctx.font = `${style.fontSize} ${style.fontFamily}`;
      const room = input.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
      const cut = input.clientWidth > 0 && ctx.measureText(input.value).width > room;
      setAddress(echo, cut ? input.value : '');
      echo.style.display = cut ? 'block' : 'none';
    }

    function bindAddressEcho(input, echo) {
      const sync = () => syncAddressEcho(input, echo);
      input.addEventListener('input', sync);
      new ResizeObserver(sync).observe(input);  // shown, rotated, resized
    }

    // Once #combinedResult holds a transaction: say so, fold the hex away and
    // hand the primary look on. Anything that is not hex stays in plain sight.
    function syncCombineState() {
      const result = document.getElementById('combinedResult');
      const isTx = /^[0-9a-f]+$/i.test(result.textContent.trim());
      const done = document.getElementById('combinedDone');
      done.textContent = !isTx ? '' : broadcastConfirmed()
        ? 'Sent to the network. The transaction ID is below.'
        : finalPsbt
        ? `${signsAddedFile() ? 'Signed' : 'Signatures combined'}. Review below, then send.`
        : 'Signed transaction scanned. Review below, then send.';
      done.style.display = isTx ? 'block' : 'none';
      const toggle = document.getElementById('combinedRaw');
      toggle.style.display = isTx ? 'block' : 'none';
      result.classList.toggle('collapsed', isTx);  // CSS shows it when the details is open
      const button = document.getElementById('combinePsbt');
      const secondary = isTx && psbtAccumulator.length === 0;
      button.classList.toggle('btn-secondary', secondary);
      button.classList.toggle('btn-primary', !secondary);
    }
    new MutationObserver(() => {
      document.getElementById('combinedRaw').open = false;
      syncCombineState();
    }).observe(document.getElementById('combinedResult'), { childList: true, characterData: true, subtree: true });

    // Only a confirmed TXID counts: not a rejection, not "outcome unknown"
    // (which also names a TXID), not the offline build's guidance.
    function broadcastConfirmed() {
      const said = document.getElementById('broadcastResult').textContent.trim();
      return /^Broadcasted TXID:\s*[0-9a-f]{64}$/i.test(said);
    }
    new MutationObserver(() => {
      const sent = broadcastConfirmed();
      const button = document.getElementById('broadcastTx');
      button.classList.toggle('btn-secondary', sent);
      button.classList.toggle('btn-success', !sent);
      if (document.getElementById('combinedResult').textContent) syncCombineState();
      // After the sentence above has taken its new height.
      if (sent) document.getElementById('broadcastResult').scrollIntoView({ block: 'nearest' });
    }).observe(document.getElementById('broadcastResult'), { childList: true, characterData: true, subtree: true });
    bindAddressEcho(document.getElementById('tipAddress'), document.getElementById('tipAddressFull'));

    function addPsbtToList(label, source, data) {
      psbtAccumulator.push({ label, source, data });
      renderPsbtList();
    }

    function removePsbtFromList(index) {
      psbtAccumulator.splice(index, 1);
      renderPsbtList();
    }

    function renderPsbtList() {
      if (document.getElementById('combinedResult').textContent) syncCombineState();
      const container = document.getElementById('psbtListContainer');
      const list = document.getElementById('psbtList');
      list.innerHTML = '';
      if (psbtAccumulator.length === 0) {
        container.style.display = 'none';
        return;
      }
      container.style.display = '';
      psbtAccumulator.forEach((item, idx) => {
        const row = document.createElement('div');
        row.className = 'psbt-list-item';
        const sourceSpan = document.createElement('span');
        sourceSpan.className = 'psbt-source';
        sourceSpan.textContent = item.source === 'qr' ? 'QR' : 'File';
        const labelSpan = document.createElement('span');
        labelSpan.className = 'psbt-label';
        labelSpan.textContent = item.label;
        const sizeSpan = document.createElement('span');
        sizeSpan.style.cssText = 'color:var(--text-secondary); white-space:nowrap; font-size:0.82rem;';
        sizeSpan.textContent = `${item.data.length.toLocaleString('en-US')} bytes`;
        // Inspect this file on its own in the decoder -- useful when a
        // hardware wallet hands back something unexpected.
        const inspect = document.createElement('a');
        inspect.className = 'psbt-inspect';
        inspect.textContent = 'inspect \u2197';
        inspect.target = '_blank';
        inspect.rel = 'noopener noreferrer';
        inspect.title = 'Open in PSBT Decoder';
        inspect.style.cssText = 'white-space:nowrap; font-size:0.82rem;';
        inspect.href = decoderUrl(Buffer.from(item.data).toString('hex'), false);
        // Offline build ships no standalone psbt-decoder/ page to open in a
        // new tab -- the Transaction Preview panel (embedded, srcdoc-based)
        // covers inspection instead.
        if (window.__OFFLINE_BUILD__) inspect.style.display = 'none';
        const removeBtn = document.createElement('button');
        removeBtn.className = 'remove';
        removeBtn.title = 'Remove this file';
        removeBtn.setAttribute('aria-label', removeBtn.title);
        removeBtn.textContent = '\u00d7';
        removeBtn.onclick = () => removePsbtFromList(idx);
        row.append(sourceSpan, labelSpan, sizeSpan, inspect, removeBtn);
        list.appendChild(row);
      });
    }

    function blankCanvas(id) {
      const canvas = document.getElementById(id);
      canvas.width = canvas.height = 0;  // whoever draws next sets the size
    }

    // Camera scanner functions
    async function startQrScanner() {
      const area = document.getElementById('qrScannerArea');
      const video = document.getElementById('qrVideo');
      const progress = document.getElementById('qrScanProgress');
      bbqrParts = [];
      urDecoder.reset();
      document.getElementById('qrProgressBarContainer').style.visibility = 'hidden';
      document.getElementById('qrProgressBar').style.width = '0%';
      progress.textContent = 'Starting camera...';
      const session = pageSession;
      let stream = null;
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' }
        });
        // The page was reset, or another scan began, while the browser asked for
        // permission: release this camera at once.
        if (pageSession !== session || scannerStream) return stream.getTracks().forEach(t => t.stop());
        scannerStream = stream;
        video.srcObject = stream;
        await video.play();
        if (scannerStream !== stream) return;  // stopped meanwhile
        area.style.display = '';
        progress.textContent = 'Point camera at QR code...';
        scanFrame();
      } catch (err) {
        if (pageSession !== session || (stream && scannerStream !== stream)) return;
        stopQrScanner();
        progress.textContent = '';
        tell('Camera access denied or unavailable: ' + err.message);
      }
    }

    function stopQrScanner() {
      // First, so that the parts go even if the camera cannot be stopped
      bbqrParts = [];
      urDecoder.reset();
      if (scannerAnimFrame) {
        cancelAnimationFrame(scannerAnimFrame);
        scannerAnimFrame = null;
      }
      if (scannerStream) {
        scannerStream.getTracks().forEach(t => t.stop());
        scannerStream = null;
      }
      const video = document.getElementById('qrVideo');
      video.srcObject = null;
      document.getElementById('qrScannerArea').style.display = 'none';
      blankCanvas('qrScanCanvas');
      document.getElementById('scanQrBtn').textContent = '\u{1F4F7} Scan QR code';
    }

    function scanFrame() {
      try {
        const video = document.getElementById('qrVideo');
        const canvas = document.getElementById('qrScanCanvas');
        if (!scannerStream || video.readyState < video.HAVE_ENOUGH_DATA) {
          scannerAnimFrame = requestAnimationFrame(scanFrame);
          return;
        }
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'dontInvert'
        });
        if (code && (code.data || code.binaryData)) {
          handleScannedQR(code.data, code.binaryData);
        }
      } catch (err) {
        console.error('QR scan error:', err);
      }
      if (scannerStream) {
        scannerAnimFrame = requestAnimationFrame(scanFrame);
      }
    }

    function handleScannedQR(data, binaryData) {
      // BBQr frame
      if (data && data.startsWith('B$')) {
        return handleBBQrPart(data);
      }
      // UR frame (SeedSigner, Passport)
      if (URDecoder.isUR(data)) {
        handleURPart(data);
        return;
      }
      // Try raw binary PSBT (byte-mode QR from hardware wallets like Coldcard Q)
      if (binaryData && binaryData.length >= 5 &&
          binaryData[0] === 0x70 && binaryData[1] === 0x73 &&
          binaryData[2] === 0x62 && binaryData[3] === 0x74 &&
          binaryData[4] === 0xff) {
        document.getElementById('qrScanProgress').textContent = 'PSBT scanned successfully!';
        addPsbtToList('QR scan (binary)', 'qr', new Uint8Array(binaryData));
        stopQrScanner();
        return;
      }
      // Try base64-encoded PSBT
      try {
        const decoded = Buffer.from(data, 'base64');
        if (decoded.length >= 5 &&
            decoded[0] === 0x70 && decoded[1] === 0x73 &&
            decoded[2] === 0x62 && decoded[3] === 0x74 &&
            decoded[4] === 0xff) {
          document.getElementById('qrScanProgress').textContent = 'PSBT scanned successfully!';
          addPsbtToList('QR scan (base64)', 'qr', new Uint8Array(decoded));
          stopQrScanner();
          return;
        }
      } catch (e) { /* not base64 */ }
      // Try hex-encoded PSBT
      try {
        if (/^[0-9a-fA-F]+$/.test(data) && data.length % 2 === 0) {
          const decoded = Buffer.from(data, 'hex');
          if (decoded.length >= 5 &&
              decoded[0] === 0x70 && decoded[1] === 0x73 &&
              decoded[2] === 0x62 && decoded[3] === 0x74 &&
              decoded[4] === 0xff) {
            document.getElementById('qrScanProgress').textContent = 'PSBT scanned successfully!';
            addPsbtToList('QR scan (hex)', 'qr', new Uint8Array(decoded));
            stopQrScanner();
            return;
          }
        }
      } catch (e) { /* not hex */ }
      // Try raw transaction hex (Coldcard Q outputs finalized tx, not PSBT, when all inputs are signed)
      const taken = /^[0-9a-fA-F]+$/.test(data) && data.length % 2 === 0 && handleScannedTxHex(data.toLowerCase());
      if (taken) return taken;
      // QR detected but not a PSBT
      document.getElementById('qrScanProgress').textContent = 'QR detected — not a PSBT';
    }

    // A signed transaction from a plain QR code or from BBQr. Returns null if it does not look
    // like one, else a promise: it was taken, or refused with a message.
    function handleScannedTxHex(hex) {
      if (!/^0[12]000000../.test(hex)) return null;
      const progress = document.getElementById('qrScanProgress');
      try {
        const scanErr = checkFinalTx(hex);
        stopQrScanner();
        if (scanErr) {
          progress.textContent = 'Scanned transaction rejected.';
          tell('Scanned transaction rejected:\n\n' + scanErr);
          return Promise.resolve();
        }
        return takeScannedTx(hex).catch(() => { progress.textContent = 'QR detected — not a PSBT'; });
      } catch (e) { return null; }
    }

    async function takeScannedTx(hex) {
      const accepted = await acceptFinalTxHex(hex, { fromScan: true });
      document.getElementById('qrScanProgress').textContent = accepted ? 'Signed transaction scanned!' : 'Scanned transaction rejected.';
      if (!accepted) return;
      renderFinalPreview();
      document.getElementById('combinedResult').innerText = finalTxHex;
      // Show broadcast section (already on the broadcast card)
      document.getElementById('broadcastSection').style.display = '';
      finalTransactionShown();
    }

    function handleBBQrPart(data) {
      const progress = document.getElementById('qrScanProgress');
      const barContainer = document.getElementById('qrProgressBarContainer');
      const bar = document.getElementById('qrProgressBar');
      // B$, encoding, file type, number of parts (2), number of this part (2)
      const fileType = data[3];
      if (fileType !== 'P' && fileType !== 'T') {
        progress.textContent = 'This QR code is not a signed transaction. Show the signed transaction on the device.';
        return;
      }
      const totalParts = parseInt(data.substring(4, 6), 36);
      const samePart = bbqrParts.find(p => p.substring(6, 8) === data.substring(6, 8));
      // Another code is shown: its parts must not be mixed with those of the one before
      if (bbqrParts.length && (bbqrParts[0].substring(0, 6) !== data.substring(0, 6) || (samePart && samePart !== data))) {
        bbqrParts = [];
      }
      if (!bbqrParts.includes(data)) bbqrParts.push(data);
      const scannedCount = bbqrParts.length;
      barContainer.style.visibility = 'visible';
      bar.style.width = `${(scannedCount / totalParts) * 100}%`;
      progress.textContent = `Scanned ${scannedCount} of ${totalParts} parts`;
      if (scannedCount !== totalParts) return;
      const startAgain = (text) => {
        progress.textContent = text;
        bbqrParts = [];
        bar.style.width = '0%';
      };
      let raw;
      try {
        raw = new Uint8Array(joinQRs(bbqrParts).raw);
      } catch (err) {
        return startAgain(`BBQr decode error: ${err.message}. Retrying...`);
      }
      if (fileType === 'T') {  // a Coldcard Q that finalized every input
        return handleScannedTxHex(Buffer.from(raw).toString('hex')) ||
          startAgain('This QR code holds other data, not a signed transaction.');
      }
      if (!isPsbtBytes(raw)) return startAgain('This QR code holds other data, not a PSBT.');
      progress.textContent = 'BBQr scan complete!';
      addPsbtToList(`BBQr scan (${totalParts} parts, PSBT)`, 'qr', raw);
      stopQrScanner();
    }

    const isPsbtBytes = bytes => [0x70, 0x73, 0x62, 0x74, 0xff].every((byte, i) => bytes[i] === byte);

    // What else wallets show as a UR code, for the message
    const UR_TYPE_NAMES = {
      'crypto-account': 'an account', 'account-descriptor': 'an account', 'crypto-multi-accounts': 'a list of accounts',
      'crypto-hdkey': 'an extended key', 'hdkey': 'an extended key',
      'crypto-output': 'a wallet descriptor', 'output-descriptor': 'a wallet descriptor',
      'crypto-address': 'an address', 'address': 'an address',
      'crypto-seed': 'a seed', 'seed': 'a seed', 'crypto-bip39': 'seed words',
      'crypto-sskr': 'a share of a seed', 'sskr': 'a share of a seed',
      'crypto-eckey': 'a key', 'eckey': 'a key',
    };

    function handleURPart(data) {
      const progress = document.getElementById('qrScanProgress');
      const bar = document.getElementById('qrProgressBar');
      const result = urDecoder.receive(data);
      if (result.state === 'progress') {
        document.getElementById('qrProgressBarContainer').style.visibility = 'visible';
        // Mixed parts count in the bar at once, in the text when they are solved
        bar.style.width = `${(result.useful / result.total) * 100}%`;
        progress.textContent = `Recovered ${result.recovered} of ${result.total} parts`;
      } else if (result.state === 'other-type') {
        const name = Object.hasOwn(UR_TYPE_NAMES, result.type) ? UR_TYPE_NAMES[result.type] : 'something else';
        progress.textContent = `This QR code is ${name}, not a signed PSBT. Show the signed transaction on the device.`;
      } else if (result.state === 'refused') {
        if (result.reason === 'too-large') {
          progress.textContent = 'This UR code is too large to scan. Add the signed file instead.';
        } else if (result.reason === 'damaged') {
          bar.style.width = '0%';
          progress.textContent = 'The scanned parts do not fit together. Starting again...';
        } else if (result.reason === 'other-content') {
          bar.style.width = '0%';
          progress.textContent = 'This QR code holds other data, not a PSBT. Starting again...';
        } else if (bar.style.width === '0%' || !bar.style.width) {
          progress.textContent = 'This UR code could not be read. Hold the camera still...';
        }
      } else if (isPsbtBytes(result.bytes)) {
        progress.textContent = 'UR scan complete!';
        addPsbtToList(`UR scan (${result.total} ${result.total === 1 ? 'part' : 'parts'}, PSBT)`, 'qr', result.bytes);
        stopQrScanner();
      } else {
        bar.style.width = '0%';
        progress.textContent = 'This QR code holds other data, not a PSBT';
      }
    }

    // ── Fetch QR Scanner (Step 1: scan address/WIF/xpub QR codes) ──

    function parseFetchQrData(data) {
      if (!data || typeof data !== 'string') return null;
      const trimmed = data.trim();
      if (!trimmed) return null;

      // 1. Gift wallet sweep URL (contains sweep.html with wif param)
      if (trimmed.includes('sweep.html') && trimmed.includes('wif=')) {
        try {
          const url = new URL(trimmed);
          const wif = url.searchParams.get('wif');
          if (wif) return { value: wif, autoFetch: true };
        } catch (e) { /* not a valid URL, fall through */ }
      }

      // 2. BIP21 URI (bitcoin:address?params)
      if (/^bitcoin:/i.test(trimmed)) {
        const withoutScheme = trimmed.replace(/^bitcoin:/i, '');
        const address = withoutScheme.split('?')[0];
        if (address) return { value: address, autoFetch: true };
      }

      // 3. An account key with its origin, as SeedSigner shows it. Anything else in this form
      // can be a private key: it does not get into the field.
      if (trimmed.startsWith('[')) {
        const { error, isPublic } = readKeyWithOrigin(trimmed);
        return error && !isPublic ? { error } : { value: trimmed, autoFetch: true };
      }

      // 4. Extended key, WIF, or plain address — use as-is
      if (isExtendedKey(trimmed)) return { value: trimmed, autoFetch: true };
      if (isWif(trimmed)) return { value: trimmed, autoFetch: true };
      const net = getSelectedNetwork();
      if (validateBitcoinAddress(trimmed, net)) return { value: trimmed, autoFetch: true };

      // 5. Unrecognized but non-empty string — paste as-is, let user decide
      return { value: trimmed, autoFetch: false };
    }

    async function startFetchQrScanner() {
      const area = document.getElementById('fetchScannerArea');
      const video = document.getElementById('fetchQrVideo');
      const progress = document.getElementById('fetchScanProgress');
      const statusEl = document.getElementById('fetchStatus');
      fetchUrDecoder.reset();
      if (statusEl.textContent === keyRefusal) statusEl.textContent = '';
      progress.textContent = 'Starting camera...';
      const session = pageSession;
      let stream = null;
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' }
        });
        if (pageSession !== session || fetchScannerStream) return stream.getTracks().forEach(t => t.stop());
        fetchScannerStream = stream;
        video.srcObject = stream;
        await video.play();
        if (fetchScannerStream !== stream) return;  // stopped meanwhile
        area.style.display = '';
        progress.textContent = 'Point camera at QR code...';
        fetchScanFrame();
      } catch (err) {
        if (pageSession !== session || (stream && fetchScannerStream !== stream)) return;
        stopFetchQrScanner();
        progress.textContent = '';
        document.getElementById('fetchStatus').textContent = 'Camera access denied: ' + err.message;
      }
    }

    function stopFetchQrScanner() {
      fetchUrDecoder.reset();  // first, as in stopQrScanner()
      if (fetchScannerAnimFrame) {
        cancelAnimationFrame(fetchScannerAnimFrame);
        fetchScannerAnimFrame = null;
      }
      if (fetchScannerStream) {
        fetchScannerStream.getTracks().forEach(t => t.stop());
        fetchScannerStream = null;
      }
      const video = document.getElementById('fetchQrVideo');
      blankCanvas('fetchQrScanCanvas');  // its last frame can show a private key
      video.srcObject = null;
      document.getElementById('fetchScannerArea').style.display = 'none';
    }

    function fetchScanFrame() {
      try {
        const video = document.getElementById('fetchQrVideo');
        const canvas = document.getElementById('fetchQrScanCanvas');
        if (!fetchScannerStream || video.readyState < video.HAVE_ENOUGH_DATA) {
          fetchScannerAnimFrame = requestAnimationFrame(fetchScanFrame);
          return;
        }
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'dontInvert'
        });
        if (code && code.data) {
          handleFetchScannedQR(code.data);
        }
      } catch (err) {
        console.error('Fetch QR scan error:', err);
      }
      if (fetchScannerStream) {
        fetchScannerAnimFrame = requestAnimationFrame(fetchScanFrame);
      }
    }

    function handleFetchScannedQR(data) {
      const progress = document.getElementById('fetchScanProgress');
      const result = URDecoder.isUR(data) ? readFetchURPart(data) : parseFetchQrData(data);
      if (result && result.scanOn) {
        progress.textContent = result.scanOn;
        return;
      }
      if (result && result.error) {
        progress.textContent = '';
        stopFetchQrScanner();
        showKeyRefusal(result.error);
        return;
      }

      if (!result) {
        progress.textContent = 'QR detected \u2014 not a recognized address or key';
        return;
      }

      const fetchInput = document.getElementById('fetchAddress');
      fetchInput.value = result.value;
      progress.textContent = 'Scanned successfully!';
      stopFetchQrScanner();

      if (result.autoFetch) {
        fetchUtxos();
      }
    }

    // Remembered, so that the next scan can take it away, and nothing but it: a lookup can be running.
    let keyRefusal = null;
    function showKeyRefusal(text) {
      document.getElementById('fetchStatus').textContent = keyRefusal = text;
    }

    // One frame of a UR code. Returns { scanOn: text } while it is not complete, else the same
    // as parseFetchQrData().
    function readFetchURPart(data) {
      const result = fetchUrDecoder.receive(data);
      if (result.state === 'progress') return { scanOn: `Recovered ${result.recovered} of ${result.total} parts` };
      if (result.state === 'other-type') {
        const name = Object.hasOwn(UR_TYPE_NAMES, result.type) ? UR_TYPE_NAMES[result.type]
          : /^(crypto-)?psbt$/.test(result.type) ? 'a transaction' : 'something else';
        return { scanOn: `This QR code is ${name}. Show an address or the wallet's public key (xpub) instead.` };
      }
      if (result.state === 'refused') {
        return { scanOn: result.reason === 'damaged'
          ? 'The scanned parts do not fit together. Starting again...'
          : 'This UR code could not be read. Hold the camera still...' };
      }
      const { text, error } = accountKeyText(result.bytes);
      return error ? { error } : parseFetchQrData(text);
    }

    // ── An account key with its origin: [fingerprint/84h/0h/0h]zpub… ──
    // SeedSigner shows this as a static code, or the same as a crypto-account (animated).

    const PRIVATE_KEY_CODE = 'This looks like a wallet\'s private key and was not kept. ' +
      'Dustpan takes a wallet\'s public key (xpub, ypub, zpub) or one private key in WIF form.';
    const UNREADABLE_KEY = 'The key could not be read and was not kept. Check it, or copy it again.';
    const NOT_KEY_WITH_ORIGIN = 'This is not a public key with its origin, like [fingerprint/84h/0h/0h]zpub. It was not kept.';
    const MULTISIG_KEY = 'This is the key of a multisig wallet. Dustpan can only sweep wallets with a single key. Nothing was added.';
    const ORIGIN_MISMATCH = 'The path does not belong to this key, its type of address or its network. Nothing was added.';
    const NOT_STANDARD_PATH = 'This key is not from a standard account (84h Native SegWit, 86h Taproot, 49h Nested SegWit), so the device ' +
      'could not find its keys again. Nothing was added.';

    // The text that the same device shows as a static code, or { error }
    function accountKeyText(bytes) {
      const { refused, keys, multisig } = URDecoder.readAccount(bytes);
      if (refused === 'private-key') return { error: PRIVATE_KEY_CODE };
      if (refused === 'contradiction') return { error: ORIGIN_MISMATCH };
      if (refused) return { error: 'This account code could not be understood. Show the public key (xpub) as a static QR code. Nothing was added.' };
      // Before the count: for a path that it does not know, SeedSigner lists the one key under every type
      if (keys.length && !keys.some(k => k.path[0]?.index === HD_TYPES[k.type].purpose)) return { error: NOT_STANDARD_PATH };
      if (keys.length > 1) {
        return { error: 'This code holds more than one type of address. On the device, export only the one you want: ' +
          'Native SegWit, Nested SegWit or Taproot. Nothing was added.' };
      }
      if (!keys.length) {
        return { error: multisig ? MULTISIG_KEY
          : 'This account has a type of address that Dustpan cannot find coins for with a public key. Nothing was added.' };
      }
      const { type, testnet, key, chainCode, xfp, parent, path } = keys[0];
      const last = path.at(-1);
      const raw = Buffer.alloc(78);
      raw.write({ p2wpkh: ['04b24746', '045f1cf6'], 'p2sh-p2wpkh': ['049d7cb2', '044a5262'], p2tr: ['0488b21e', '043587cf'] }[type][testnet ? 1 : 0], 0, 'hex');
      raw[4] = path.length;
      raw.writeUInt32BE(parent, 5);
      raw.writeUInt32BE(last.index + (last.hardened ? 0x80000000 : 0), 9);
      raw.set(chainCode, 13);
      raw.set(key, 45);
      return { text: `[${xfp}${path.map(p => `/${p.index}${p.hardened ? 'h' : ''}`).join('')}]${bs58check.encode(raw)}` };
    }

    // Only for the choice of the message: xprv and the like (the version bytes make these letters, so a
    // wrong checksum does not matter), a WIF of any network, or private data under a public version.
    function looksPrivate(key) {
      if (/^[tuvxyz]prv/i.test(key)) return true;
      for (const net of [bitcoin.networks.bitcoin, bitcoin.networks.testnet]) {
        try { ECPair.fromWIF(key, net); return true; } catch (e) { /* no WIF of this network */ }
      }
      try { return bs58check.decode(key)[45] === 0; } catch (e) { return false; }
    }

    // { xpub, xfp, types } for openHdImport(), or { error, isPublic }. isPublic: the text holds
    // nothing but a public key and its origin, so it may stay in the field. A wrong origin is
    // refused, never repaired: the device could not sign with it.
    function readKeyWithOrigin(text) {
      const match = /^\[([0-9a-f]{8})((?:\/\d{1,10}['’′h]?)*)\]([1-9a-z]+)$/i.exec(text);
      if (!match) return { error: NOT_KEY_WITH_ORIGIN };
      const [, fingerprint, pathText, xpub] = match, xfp = fingerprint.toLowerCase();
      let key, isTestnet, node, prefixTypes, multisig;
      try {
        ({ key, isTestnet } = normalizeExtendedKey(xpub));
        node = bip32.fromBase58(key, isTestnet ? bitcoin.networks.testnet : bitcoin.networks.bitcoin);
        const version = getOriginalVersionHex(xpub);
        prefixTypes = XPUB_ADDRESS_TYPES.get(version).map(t => t.type);
        multisig = ['02aa7ed3', '02575483', '0295b43f', '024289ef'].includes(version);  // Zpub, Vpub, Ypub, Upub
      } catch (e) {
        return { error: looksPrivate(xpub) ? PRIVATE_KEY_CODE : UNREADABLE_KEY };
      }
      const no = error => ({ error, isPublic: true });
      const wrongNetwork = extendedKeyNetworkError(isTestnet);
      if (wrongNetwork) return no(wrongNetwork);
      const path = pathText.split('/').slice(1).map(p => ({ index: parseInt(p, 10), hardened: /\D$/.test(p) }));
      // The key itself says how deep it is and its own number; a master key is its own fingerprint.
      // Whether the fingerprint above an account key is right, only the device knows.
      const last = path.at(-1);
      if (path.some(p => p.index >= 0x80000000) || path.length !== node.depth ||
          (last && last.index + (last.hardened ? 0x80000000 : 0) !== node.index) ||
          (!last && Buffer.from(node.fingerprint).toString('hex') !== xfp)) return no(ORIGIN_MISMATCH);
      if (multisig || (path.length && path[0].index === 48)) return no(MULTISIG_KEY);
      let types = prefixTypes;
      if (path.length) {  // else a master key: hdFullPathFor() knows its path too
        const type = Object.keys(HD_TYPES).find(t => HD_TYPES[t].purpose === path[0].index);
        if (!type || path.length !== 3 || !path.every(p => p.hardened)) return no(NOT_STANDARD_PATH);
        // xpub and tpub are used for every type; the others name theirs
        if (path[1].index !== (isTestnet ? 1 : 0) || (prefixTypes.length === 1 && prefixTypes[0] !== type)) return no(ORIGIN_MISMATCH);
        types = [type];
      }
      return { xpub, xfp, types };
    }

    // Detect local server mode and auto-select network:
    // - Regtest server (/api/health mode:'regtest') → regtest
    // - Connect bridge (/api/health mode:'connect') → the bridged chain
    // - Static server (localhost, no /api/health, or mode:'static') → testnet4
    // - GitHub Pages (not localhost) → mainnet
    let serverMode = false;
    // True only when the local server is bridging an EXISTING bitcoind
    // (server/server.py --connect) rather than a spawned regtest node --
    // scantxoutset there can take minutes, so fetches need a longer timeout.
    let serverConnectMode = false;
    // The network whose node that server stands for, or null: its requests go to /api.
    let serverNetwork = null;
    let networkDetected = false;  // true once detectServer() has set #network
    const isLocalhost = ['localhost', '127.0.0.1'].includes(location.hostname);
    // False while this page may turn out to belong to the user's own node: until then
    // nothing is asked of any backend. server.py answers only to localhost and IP
    // addresses, so a page under any other name (dustpan.byteapps.com) never waits.
    let serverKnown = !!window.__OFFLINE_BUILD__ ||
      !(isLocalhost || /^(\d+(\.\d+){3}|\[.*\])$/.test(location.hostname));
    // /api/health's 'chain' (server/server.py --connect mode) -> this page's
    // network dropdown values.
    const CONNECT_CHAIN_TO_NETWORK = { mainnet: 'mainnet', testnet4: 'testnet', regtest: 'regtest' };
    // True after every try of a detection went without an answer. Not the same as "no
    // node here": the page then asks nobody, says so, and the next click asks again.
    let serverSilent = false;
    // True when the answer came after the first try: the user may be at work by then.
    let serverLate = false;
    // The first limit is for the usual case. A second tab that holds all the browser's
    // connections, weak Wi-Fi or a busy node needs the longer ones: 17 seconds in all.
    const HEALTH_LIMITS_MS = [2000, 5000, 8000], HEALTH_PAUSE_MS = 1000;
    const NO_SERVER_ANSWER = "This page's own server did not answer, so nothing was looked up. " +
      'Click again, or enter a server under Backend. Reloading may help too, but it empties this page.';
    const NO_SERVER_ANSWER_BACKEND = "This page's own server did not answer, so nothing is looked up. " +
      'Enter a server here, or press "Find coins" or the button at the end of step 1 to ask it again. Reloading may help too, but it empties this page.';
    const NO_SERVER_ANSWER_WIF = "This page's own server did not answer, so nothing was looked up and the key was taken " +
      'out of the field. Enter the key again and press "Find coins", or enter a server under Backend first. ' +
      'Reloading may help too, but it empties this page.';
    const NO_SERVER_ANSWER_BROADCAST = "This page's own server did not answer, so nothing was sent. " +
      'Ask again, or download the transaction and send it another way.';
    const USES_MEMPOOL_SPACE = 'This network uses mempool.space.';
    const undecidedError = (text) => Object.assign(new Error(text), { final: true, noServer: true });

    // Whether requests for the selected network may go out. A Backend is the user's own
    // choice, so with one it does not matter whose page this is.
    function backendDecided() {
      return serverKnown || !!getBackendOverride(document.getElementById('network').value);
    }

    // Returns when requests may go out, else throws. Await it before every request.
    // `again`: the user clicked, so ask the server again if it did not answer before.
    // A late answer that leaves the network to mempool.space ends the wait with an error:
    // the click was made when that was not known, so it takes another one.
    async function serverReady(again = false) {
      if (backendDecided()) return;
      if (again && serverSilent) serverDetection = detectServer(true).catch(detectFailed);
      let over = false;
      const end = serverDetection.then(() => { over = true; });
      // A Backend applied meanwhile ends the wait too.
      while (!over && !backendDecided()) await Promise.race([end, new Promise(done => setTimeout(done, 200))]);
      if (serverLate && usesMempoolSpace() && !getBackendOverride(document.getElementById('network').value)) {
        throw Object.assign(undecidedError(`${USES_MEMPOOL_SPACE} Click again to go on.`), { nowPublic: true });
      }
      if (!backendDecided()) throw undecidedError(NO_SERVER_ANSWER);
    }

    // /api/health's document, null from a plain web server (a 404, or a page that is not
    // that document), or undefined when that stays open: a timeout, a lost connection,
    // any other status. A 403 or 429, say, can come from something in front of the bridge.
    async function askHealth(limit) {
      let text;
      try {
        const resp = await fetch('/api/health', { signal: AbortSignal.timeout(limit) });
        if (resp.status === 404) return null;
        if (resp.status !== 200) return undefined;
        text = await resp.text();
      } catch { return undefined; }
      try {
        const data = JSON.parse(text);
        return data && data.status === 'ok' ? data : null;
      } catch { return null; }
    }

    const detectFailed = e => {
      console.error('[detectServer]', e && e.name);
      if (serverKnown) return;
      serverSilent = true;  // else no click would ask again
      updateBackendSummary();
    };
    let serverDetection = detectServer().catch(detectFailed);
    // `late`: the user may be at work on the page by now. Then no network is chosen for
    // them: a bridge for another one asks first, a plain web server changes nothing.
    async function detectServer(late = false) {
      // Offline build: no server can ever answer, and the file:// origin
      // can't make the request anyway -- skip it outright rather than
      // letting it fail, so a Tails/Tor Browser session never fires a single
      // network request at load. Falls through to the same "not localhost"
      // branch below, which already defaults to mainnet.
      if (window.__OFFLINE_BUILD__) {
        const networkEl = document.getElementById('network');
        if (!window.__TEST_MODE__) {
          const opt = document.querySelector('#network option[value="regtest"]');
          if (opt) opt.remove();
        }
        networkEl.dispatchEvent(new Event('change'));
        if (typeof updateBroadcastButton === 'function') updateBroadcastButton();
        networkDetected = true;
        return;
      }
      serverSilent = false;
      if (late) updateBackendSummary();
      let health = await askHealth(HEALTH_LIMITS_MS[0]);
      for (const limit of serverKnown ? [] : HEALTH_LIMITS_MS.slice(1)) {
        if (health !== undefined) break;
        late = true;
        await new Promise(done => setTimeout(done, HEALTH_PAUSE_MS));
        health = await askHealth(limit);
      }
      if (health === undefined && !serverKnown) {
        serverSilent = true;
        updateBackendSummary();
        return;
      }
      // 'mode' is the current health contract (static/regtest/connect).
      // A legacy response carrying only 'regtest: true' (no 'mode') is
      // treated as regtest, same as before.
      const mode = health ? health.mode || (health.regtest ? 'regtest' : 'static') : null;
      const chain = health ? health.chain || null : null;
      const bridged = mode === 'regtest' || mode === 'connect';
      const nodeNetwork = !bridged ? null : (mode === 'connect' && CONNECT_CHAIN_TO_NETWORK[chain]) || 'regtest';
      const networkEl = document.getElementById('network');
      const publicSite = !bridged && !late && !isLocalhost && !window.__TEST_MODE__;
      const to = nodeNetwork || (late ? networkEl.value : isLocalhost ? 'testnet' : publicSite ? 'mainnet' : networkEl.value);

      // Until the answer the rest of the page knows nothing of this server: no request goes
      // out, neither for the network shown nor for the new one.
      const { agreed, asked } = await askServerNetwork(to, late);
      serverMode = bridged;
      serverConnectMode = mode === 'connect';
      if (bridged) serverNetwork = nodeNetwork;
      serverKnown = true;
      serverLate = late;
      if (agreed && !(late && networkEl.value === to)) {  // the same one again would empty the Backend box
        applyNetwork(to, asked);
      } else {  // or the user declined the switch; nothing was loaded yet
        updateBackendSummary();
        fetchFeeRates();
        fetchTipHeight();
      }
      if (publicSite) {
        const opt = document.querySelector('#network option[value="regtest"]');
        if (opt && !opt.selected) opt.remove();
      }
      updateBroadcastButton();
      networkDetected = true;
    }

    // Whether `base` is this page's own server.py, also when typed as a Backend.
    // It counts localhost and 127.0.0.1 as one host, so this does too.
    function isPageServer(base) {
      if (!serverMode && serverKnown) return false;  // not known yet: its own /api can only be a bridge
      const own = new URL('/api', location.href), u = new URL(base, location.href);
      return u.protocol === own.protocol && u.port === own.port && u.pathname.replace(/\/+$/, '') === own.pathname &&
        (u.hostname === own.hostname || (isLocalhost && /^(localhost|127\.0\.0\.1)$/.test(u.hostname)));
    }

    // scantxoutset (server/server.py --connect) is synchronous and can take
    // MINUTES against a mainnet node's full UTXO set; the regular ~15s
    // address-fetch timeout applies to every other backend.
    function scansSlowly(base) { return (serverConnectMode || !serverKnown) && isPageServer(base); }
    function utxoFetchTimeoutMs(base = getMempoolBaseUrl()) {
      return scansSlowly(base) ? 600000 : 15000;
    }
    function scanStatusHint(base) {
      return scansSlowly(base) ? ' (your node searches through all coins — the first lookup can take minutes on mainnet)' : '';
    }

    // Cache of txid → full raw transaction hex (for nonWitnessUtxo)
    const rawTxCache = new Map();

    // Key origins Dustpan genuinely knows (HD import), so change/self-send
    // outputs can carry one without fabrication (issue #2). An xpub does not
    // reveal the master fingerprint: the user types it into the source label,
    // usually after the import. So derivations are stored without it and
    // fingerprints live once per xpub; the two are joined only on read, by
    // knownOriginFor(). Everything here is cleared on resetAll.
    const knownOriginsByAddress = new Map();  // address -> {derivationPath, pubkey, xpub, xfp}
    const hdWallets = new Map();              // "xpub|type" -> imported wallet (see rememberHdWallet)
    const hdFingerprints = new Map();         // xpub -> valid 8-hex master fingerprint

    function isValidFingerprint(xfp) { return /^[0-9a-f]{8}$/i.test(xfp || ''); }

    // xfp may be missing here; such an entry is unusable until the wallet's
    // fingerprint is typed (knownOriginFor returns null for it).
    function rememberAddressOrigin(address, origin) {
      if (!address || !origin) return;
      if (!(origin.derivationPath && origin.pubkey)) return;
      knownOriginsByAddress.set(address, {
        xfp: isValidFingerprint(origin.xfp) ? origin.xfp : '',
        derivationPath: String(origin.derivationPath).replace(/[hH]/g, "'"),
        pubkey: origin.pubkey,
        xpub: origin.xpub || '',
      });
    }

    // Sets (valid 8 hex) or clears (anything else) an xpub's fingerprint.
    function setHdFingerprint(xpub, xfp) {
      const v = (xfp || '').trim();
      if (isValidFingerprint(v)) hdFingerprints.set(xpub, v);
      else hdFingerprints.delete(xpub);
    }

    // The complete, usable origin of an address, or null. The only reader of
    // the registry: an origin without a valid fingerprint never gets out.
    function knownOriginFor(address) {
      const known = knownOriginsByAddress.get(address) || resolveHdOriginForAddress(address);
      if (!known) return null;
      const xfp = (known.xpub && hdFingerprints.get(known.xpub)) || known.xfp;
      return isValidFingerprint(xfp) ? { ...known, xfp } : null;
    }

    function clearHdOrigins() {
      knownOriginsByAddress.clear();
      hdWallets.clear();
      hdFingerprints.clear();
    }

    // `base`: the one its run began with, see fetchPrevTxs(). Without it, the current one.
    async function fetchRawTx(txid, base = null) {
      const want = String(txid || '').trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(want)) throw new Error('Invalid txid');
      if (rawTxCache.has(want)) return rawTxCache.get(want);
      if (window.__OFFLINE_BUILD__) throw new Error('Offline build: no network lookups');
      const stop = sessionStop.signal;
      if (!base) {
        await serverReady();
        // The network changed meanwhile: this transaction is not the new backend's business.
        if (stop.aborted) throw new Error('Cancelled');
        base = getMempoolBaseUrl();
      }
      const wrongAnswer = (why) => Object.assign(new Error(why), { final: true });
      // Bounded: this is awaited inside the Create click; a stalled
      // mempool.space response used to hang creation with no feedback.
      const timeout = AbortSignal.timeout(10000);
      const signal = AbortSignal.any ? AbortSignal.any([timeout, stop]) : timeout;
      const resp = await fetch(`${base}/tx/${want}/hex`, { signal });
      if (!resp.ok) {
        throw Object.assign(new Error(`Failed to fetch tx ${want}: ${resp.status}`), {
          final: resp.status === 404,  // asking again would not help
          slowDown: resp.status === 429,
          retryAfter: resp.headers.get('Retry-After'),
        });
      }
      const hex = (await resp.text()).trim().toLowerCase();
      if (!/^[0-9a-f]+$/.test(hex) || hex.length < 20 || hex.length % 2 !== 0) {
        throw wrongAnswer(`Backend returned non-hex transaction for ${want}`);
      }
      let parsed;
      try { parsed = bitcoin.Transaction.fromHex(hex); }
      catch (e) { throw wrongAnswer(`Backend returned undecodable transaction for ${want}`); }
      const got = parsed.getId().toLowerCase();
      if (got !== want) {
        throw wrongAnswer(`Previous-tx hash mismatch: requested ${want}, got ${got}`);
      }
      rawTxCache.set(want, hex);
      return hex;
    }

    // ---------------- Previous transactions, many at a time ----------------
    const TX_PARALLEL = 6;
    const TX_RETRIES = 3;
    let txRetryUnit = 1000;  // ms; tests shorten it

    // Pause before retry number `retry` (1, 2, 3): 1, 2, 4 seconds, or what the
    // server asked for in Retry-After (seconds or a date), at most 30 seconds.
    function txRetryPause(retry, retryAfter) {
      const asked = /^\d+$/.test(retryAfter || '') ? retryAfter * 1000 : Date.parse(retryAfter) - Date.now();
      return Math.min(30000, asked > 0 ? asked : txRetryUnit * 2 ** (retry - 1));
    }

    // Fetches transactions into rawTxCache. Failures are not reported: whoever
    // needs one looks it up with cachedPrevout(). onDone(txid) is called for each
    // one that was fetched or given up. After TX_PARALLEL failures in a row the
    // server is taken to be down, and the rest is not asked for. onStall(true) after
    // the third failed attempt in a row, onStall(false) at the next answer; a 429 is
    // an answer. All of them are asked of `base`, the backend that knows of these coins
    // already. When the page's backend changes, the run ends: the new one is not told.
    // It stays ended if the backend changes back, and the result is then true: some of
    // the transactions were not asked for.
    async function fetchPrevTxs(txids, cancelled, { base = currentBase(), retries = TX_RETRIES, onDone = () => {}, onStall = () => {} } = {}) {
      let left = !base;
      const stopped = () => cancelled() || (left ||= currentBase() !== base);
      const waiting = [...new Set(txids)].filter(txid => !rawTxCache.has(txid));
      const { signal } = sessionStop;
      const pause = (ms) => new Promise(resolve => {
        const timer = setTimeout(resolve, ms);
        signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
      });
      let failedInARow = 0, unanswered = 0, resumeAt = 0;
      const worker = async () => {
        while (waiting.length && !stopped() && failedInARow < TX_PARALLEL) {
          const txid = waiting.shift();
          for (let attempt = 1; ; attempt++) {
            // A 429 to one request holds back all of them.
            while (Date.now() < resumeAt && !stopped()) await pause(resumeAt - Date.now());
            if (stopped()) return;
            try {
              await fetchRawTx(txid, base);
              failedInARow = 0;
              if (unanswered >= 3) onStall(false);
              unanswered = 0;
              break;
            } catch (err) {
              if (stopped()) return;
              if (!err.final && !err.slowDown) {
                if (++unanswered === 3) onStall(true);
              } else {
                if (unanswered >= 3) onStall(false);
                unanswered = 0;
              }
              if (err.final) break;
              if (attempt > retries) { failedInARow++; break; }
              const ms = txRetryPause(attempt, err.retryAfter);
              if (err.slowDown) resumeAt = Math.max(resumeAt, Date.now() + ms);
              else await pause(ms);
            }
          }
          onDone(txid);
        }
      };
      await Promise.all(Array.from({ length: TX_PARALLEL }, worker));
      return left;
    }

    function validateUtxoShape(u, expectAddress) {
      if (!u || typeof u !== 'object') throw new Error('Invalid coin entry');
      const txid = String(u.txid || '').trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error('coin missing/invalid txid');
      const vout = Number(u.vout);
      if (!Number.isInteger(vout) || vout < 0 || vout > 0xffffffff) {
        throw new Error(`coin ${txid} has invalid vout`);
      }
      const value = Number(u.value);
      if (!Number.isInteger(value) || value < 0 || value > 21e14) {
        throw new Error(`coin ${txid}:${vout} has invalid value`);
      }
      if (expectAddress && u.status && typeof u.status !== 'object') {
        throw new Error(`coin ${txid}:${vout} has invalid status shape`);
      }
      return { txid, vout, value };
    }

    function tooManyCoins(who, count, several) {
      return `${who} ${several ? 'have' : 'has'} ${count} for this server to list. ` +
        `To sweep ${several ? 'them' : 'it'}, use your own node under Backend.`;
    }

    // The ONE way an address's UTXOs are read from a backend. Returns normalized
    // {txid, vout, value} rows, all validated, or throws with a readable reason
    // -- so callers never add anything from a partially valid response. Errors
    // carry `malformed` when the backend answered with bad data (a retry would
    // not help).
    async function fetchAddressUtxos(base, address) {
      const bad = (why) => Object.assign(new Error(`Malformed response: ${why}`), { malformed: true });
      const resp = await fetch(`${base}/address/${address}/utxo`, { signal: AbortSignal.timeout(utxoFetchTimeoutMs(base)) });
      if (!resp.ok) {
        // mempool.space: 400 "Too many unspent transaction outputs (>500)..."
        const answer = resp.status === 400 ? await resp.text().catch(() => '') : '';
        const tooMany = /too many unspent[^(]*(?:\(>\s*(\d+)\))?/i.exec(answer);
        if (tooMany) {
          const count = tooMany[1] ? `more than ${tooMany[1]} coins, too many` : 'too many coins';
          throw Object.assign(new Error(tooManyCoins('This address', count)), { tooMany: count });
        }
        throw new Error(`API error: ${resp.status}`);
      }
      // Not resp.json(): Safari's error for bad JSON is not a SyntaxError. An error
      // while reading is the network's, so it stays outside the try.
      const answer = await resp.text();
      let body;
      try {
        body = JSON.parse(answer);
      } catch {
        throw bad('not valid JSON');
      }
      if (!Array.isArray(body)) throw bad('coin list is not an array');
      const seen = new Set();
      return body.map(raw => {
        let utxo;
        try {
          utxo = validateUtxoShape(raw, address);
        } catch (e) {
          throw bad(e.message);
        }
        // validateUtxoShape coerces with Number(), which turns null into 0.
        if (typeof raw.vout !== 'number') throw bad(`coin ${utxo.txid} has invalid vout`);
        if (typeof raw.value !== 'number') throw bad(`coin ${utxo.txid}:${utxo.vout} has invalid value`);
        const key = `${utxo.txid}:${utxo.vout}`;
        if (seen.has(key)) throw bad(`duplicate coin ${key}`);
        seen.add(key);
        return utxo;
      });
    }

    // A row's coin as every reader must see it. The txid is lower case, as in
    // rawTxCache and in a PSBT. The output index is digits only, NaN for anything
    // else: parseInt() reads "0zz" as 0, which would match a coin the row does not name.
    function rowCoin(row) {
      const [txid, vout] = Array.from(row.querySelectorAll('input'), input => input.value.trim());
      const index = /^\d+$/.test(vout) ? Number(vout) : NaN;
      return { txid: txid.toLowerCase(), vout: index <= 0xffffffff ? index : NaN };
    }

    // Outpoints of the input rows already on the page.
    function outpointsOnPage() {
      const keys = new Set();
      document.querySelectorAll('#utxoContainer [data-utxo]').forEach(row => {
        const { txid, vout } = rowCoin(row);
        if (txid) keys.add(`${txid}:${vout}`);
      });
      return keys;
    }

    // "1 coin", "2 coins"
    function plural(n, one, many = `${one}s`) {
      return `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
    }

    function skippedUtxoNote(count) {
      return count
        ? ` Skipped ${plural(count, 'coin')} already on this page — remove the existing ${count === 1 ? 'row first to replace it' : 'rows first to replace them'}.`
        : '';
    }

    function removeEmptyInputRows() {
      endRemovalUndo();
      document.querySelectorAll('#utxoContainer [data-utxo]').forEach(row => {
        const txid = row.querySelector('input').value.trim();
        if (txid) return;
        clearRowWif(row);
        row.querySelectorAll('.wif-key').forEach(field => { field.value = ''; });
        row.remove();
      });
    }

    // Any witness program (BIP 141): a version, then one push of 2 to 40 bytes.
    function isWitnessScript(scriptHex) {
      const bytes = scriptHex.length / 2;
      return /^(00|5[1-9a-f]|60)([0-9a-f]{2})+$/i.test(scriptHex) &&
        bytes >= 4 && bytes <= 42 && parseInt(scriptHex.slice(2, 4), 16) === bytes - 2;
    }

    // True when the user can type the row's txid, output index, amount or script.
    // addFetchedInput() keeps those four in hidden fields.
    function isEditableRow(row) {
      return Array.from(row.querySelectorAll('input')).slice(0, 4).some(input => input.type !== 'hidden');
    }

    // A P2WPKH (or nested) signature covers only its own coin's amount. A server that
    // lies about a different coin in each of two signings could join the good halves
    // into one valid transaction with a huge fee. So when two or more such coins are
    // signed with keys on this page, their previous transactions are compared too.
    // Above 50 transactions that would take too long: Create asks instead.
    const CROSS_CHECK_MAX_TXS = 50;
    function amountsAtRisk(utxos) {
      const signedHere = utxos.filter(u => u.wif &&
        (/^0014[0-9a-f]{40}$/i.test(u.scriptPubKey) || isP2shScript(u.scriptPubKey.toLowerCase())));
      return new Set(signedHere.length >= 2 ? signedHere.map(u => u.txid) : []);
    }

    function crossCheckedTxids(utxos) {
      const txids = amountsAtRisk(utxos);
      return txids.size <= CROSS_CHECK_MAX_TXS ? txids : new Set();
    }

    function usesMempoolSpace() {
      return backendDecided() && getMempoolBaseUrl().startsWith('https://mempool.space/');
    }

    // The coins above whose amounts were not compared, or null when there is nothing
    // to ask: `skipped` were not looked up, because there are too many transactions,
    // `failed` were. Your own node may simply lack txindex, so there Create goes on.
    function uncheckedAmounts(utxos) {
      if (window.__OFFLINE_BUILD__ || !usesMempoolSpace()) return null;
      const atRisk = amountsAtRisk(utxos);
      const rows = document.querySelectorAll('#utxoContainer [data-utxo]');
      const lookedUp = new Set(lookedUpTxids(utxos, rows));
      const skipped = [], failed = [];
      utxos.forEach((u, i) => {
        if (!atRisk.has(u.txid) || rawTxCache.has(u.txid)) return;
        (lookedUp.has(u.txid) ? failed : skipped).push(`Input #${i + 1}`);
      });
      return skipped.length || failed.length ? { skipped, failed } : null;
    }

    // The one question Create asks about coins whose previous transactions it does
    // not have, or null: legacy coins that go into the PSBT without (see
    // coinsMissingPrevTx()), and amounts that were not compared.
    function prevTxQuestion(utxos) {
      const legacy = coinsMissingPrevTx(utxos);
      const unchecked = uncheckedAmounts(utxos);
      if (!legacy.length && !unchecked) return null;
      const said = [];
      if (legacy.length) {
        const one = legacy.length === 1;
        said.push(`${countLegacy(legacy)} would go into the PSBT without ${one ? 'its previous transaction' : 'their previous transactions'}, ` +
          `which ${window.__OFFLINE_BUILD__ ? 'this offline build cannot look up' : 'could not be fetched'}: ${shortList(legacy.map(u => u.name))}.`,
        'Bitcoin Core can still sign this file, because it looks the transactions up itself. ' +
          `A hardware wallet or Sparrow will refuse it.${nestedHint(legacy)}`);
        if (!unchecked) said.push(`The ${one ? 'amount of this coin' : 'amounts of these coins'} could not be checked.`);
      }
      const skipped = unchecked ? unchecked.skipped : [], failed = unchecked ? unchecked.failed : [];
      if (skipped.length) {
        const one = skipped.length === 1;
        said.push(`The ${one ? 'amount of this coin was' : 'amounts of these coins were'} not double-checked, because this sweep has ` +
          `too many coins to check (they come from more than ${CROSS_CHECK_MAX_TXS} transactions): ${shortList(skipped)}.`);
      }
      if (failed.length) {
        const one = failed.length === 1;
        said.push(`The ${one ? 'amount of this coin' : 'amounts of these coins'} could not be double-checked, because mempool.space ` +
          `did not send ${one ? 'its transaction' : 'their transactions'}: ${shortList(failed)}.`);
      }
      said.push('If an amount is wrong, the miner fee could be much higher than shown.');
      const fewer = 'sweep fewer coins at a time, so that Dustpan can check them';
      const safer = window.__OFFLINE_BUILD__ ? 'create the transaction to sign with the online page'
        : !skipped.length ? 'try again in a moment'
        : legacy.length || failed.length ? `${fewer}, and try the others again in a moment` : fewer;
      said.push(`Go back and ${safer} (safer), or go ahead anyway.` +
        (window.__OFFLINE_BUILD__ || usesMempoolSpace() ? '' : ' If it keeps failing, your node needs txindex=1.'));
      return said.join('\n\n');
    }

    function shortList(names) {
      return names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${(names.length - 3).toLocaleString('en-US')} more` : '');
    }

    // Create's lookup of previous transactions, only for the coins that need it:
    //  - any script but native SegWit and Taproot: the signer needs it (nested
    //    SegWit can do without, but a device then trusts the amount);
    //  - rows the user can type, which checkPrevoutsAgree() compares with it.
    // A looked-up native SegWit or Taproot row has a script made from its address,
    // and its signature covers the amount, so a wrong one makes an invalid
    // transaction. But P2WPKH signs only its own amount, so several such coins
    // signed here are looked up too: see crossCheckedTxids().
    function lookedUpTxids(utxos, rows) {
      const crossChecked = crossCheckedTxids(utxos);
      return utxos.filter((u, i) =>
        isEditableRow(rows[i]) || !isWitnessScript(u.scriptPubKey) || crossChecked.has(u.txid)).map(u => u.txid);
    }

    // True when the backend changed and stopped it, see fetchPrevTxs().
    async function fetchAllNonWitnessUtxos(onProgress = () => {}, base = currentBase()) {
      const session = pageSession;
      const asked = new Set();
      for (;;) {  // again for rows added during the wait
        const rows = Array.from(document.querySelectorAll('#utxoContainer [data-utxo]'));
        const inputs = gatherInputs();
        const coins = lookedUpTxids(inputs, rows);
        const missing = coins.filter(txid => txid.length === 64 && !rawTxCache.has(txid) && !asked.has(txid));
        if (!missing.length) return false;
        missing.forEach(txid => asked.add(txid));
        let checked = coins.length - missing.length, stalled = false;
        const report = () => onProgress(checked, coins.length, stalled);
        report();
        const left = await fetchPrevTxs(missing, () => pageSession !== session, {
          base,
          onDone: (txid) => {
            checked += missing.filter(t => t === txid).length;
            report();
          },
          onStall: (now) => { stalled = now; report(); },
        });
        if (left || pageSession !== session) return left;
      }
    }

    function getSelectedNetwork() {
      const net = document.getElementById('network').value;
      if (net === 'mainnet') return bitcoin.networks.bitcoin;
      if (net === 'testnet') return bitcoin.networks.testnet;
      if (net === 'regtest') return {
        messagePrefix: '\x18Bitcoin Signed Message:\n',
        bech32: 'bcrt',
        bip32: {
          public: 0x043587cf,
          private: 0x04358394,
        },
        pubKeyHash: 0x6f,
        scriptHash: 0xc4,
        wif: 0xef,
      };
    }

    // ---------------- Custom backend (privacy: point a network at your own
    // node instead of mempool.space) ----------------
    // Persisted per-network in localStorage so a self-hosted electrs/Fulcrum
    // choice on regtest doesn't leak onto mainnet or vice versa. Every access
    // is wrapped in try/catch: private browsing / storage-disabled contexts
    // throw on localStorage access, and this feature must degrade to "no
    // override" rather than break the page.
    const BACKEND_STORAGE_PREFIX = 'dustpan.backend.';
    function backendStorageKey(net) { return `${BACKEND_STORAGE_PREFIX}${net}`; }

    function getBackendOverride(net) {
      try {
        const v = localStorage.getItem(backendStorageKey(net));
        return v && v.trim() ? v.trim() : null;
      } catch { return null; }
    }

    function setBackendOverride(net, url) {
      try {
        if (url) localStorage.setItem(backendStorageKey(net), url);
        else localStorage.removeItem(backendStorageKey(net));
      } catch { /* storage unavailable -- override just won't persist */ }
    }

    // Explains WHY a host is blocked (the CSP connect-src allowlist exists so
    // malicious/compromised code could never exfiltrate addresses or WIFs to
    // a third party) and HOW to reach a node anyway, without loosening it.
    const BACKEND_BLOCKED_EXPLANATION =
      "This page's security policy only allows network connections to itself, " +
      "mempool.space, and localhost/127.0.0.1 -- so that malicious code could never " +
      "exfiltrate your addresses or keys to a third-party host. To reach your own node:\n" +
      "  (a) Tunnel it to localhost, e.g. ssh -L 3006:umbrel.local:3006 user@yournode, " +
      "then use http://127.0.0.1:3006\n" +
      "  (b) Self-host these static files on the same origin as your backend " +
      "(same-origin is always allowed).";

    // An https page and an http node on this computer: the browser itself may refuse,
    // or hold the request until the user allows it.
    function localNodeHint(base) {
      const u = new URL(base);
      if (location.protocol !== 'https:' || u.protocol !== 'http:' || !/^(localhost|127\.0\.0\.1)$/.test(u.hostname)) return '';
      return 'Could not reach your node. Check that it is running.\n' +
        'Chrome: allow access to the local network when it asks, then try again.\n' +
        'Safari: not possible from an https:// page; run Dustpan from your own computer.';
    }

    // Accepts only: same-origin ('self'), https://mempool.space (any path),
    // or localhost/127.0.0.1 on any port with http or https -- exactly what
    // the CSP connect-src directive allows. Anything else is rejected here
    // with an explanation rather than saved and silently blocked later by
    // the browser's own CSP enforcement.
    function validateBackendOrigin(urlStr) {
      const raw = (urlStr || '').trim();
      if (!raw) return { error: 'Enter a backend URL.' };
      let u;
      try { u = new URL(raw); } catch { return { error: 'Enter a valid URL, e.g. http://127.0.0.1:3006/api.' }; }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        return { error: 'Backend URL must use http:// or https://.' };
      }
      const sameOrigin = u.origin === location.origin;
      const isMempoolSpace = u.protocol === 'https:' && u.hostname === 'mempool.space';
      const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
      if (!sameOrigin && !isMempoolSpace && !isLocal) {
        return { error: `"${u.origin}" is blocked. ${BACKEND_BLOCKED_EXPLANATION}` };
      }
      return { url: raw.replace(/\/+$/, '') };  // trim trailing slash
    }

    // Quick liveness probe: the same endpoint fetchTipHeight() uses (a plain
    // integer), stock across mempool.space and esplora. Distinguishes a CSP
    // block (fetch() rejects with a TypeError, no request ever left the page)
    // from a reachable-but-wrong server from a timeout.
    async function probeBackendUrl(base) {
      try {
        const resp = await fetch(`${base}/blocks/tip/height`, { signal: AbortSignal.timeout(10000) });
        if (!resp.ok) return { error: `Backend responded with HTTP ${resp.status}.` };
        const height = parseInt((await resp.text()).trim(), 10);
        if (!Number.isInteger(height) || height < 0) {
          return { error: 'Backend responded, but not with a valid block height -- is it esplora-compatible?' };
        }
        return { height };
      } catch (e) {
        if (e instanceof TypeError) {
          // An allowed local address: the node is down or the address is wrong.
          if (/^(localhost|127\.0\.0\.1)$/.test(new URL(base, location.href).hostname)) {
            return { error: localNodeHint(base) ||
              'Could not reach your node. Check that it is running and that the address and port are right.' };
          }
          return { error: `Request blocked before it left the page. ${BACKEND_BLOCKED_EXPLANATION}` };
        }
        if (e.name === 'TimeoutError' || e.name === 'AbortError') {
          return { error: localNodeHint(base) || 'Backend did not respond within 10 seconds.' };
        }
        return { error: `Could not reach backend: ${e.message || e}` };
      }
    }

    // What the selected network uses without a saved override.
    function defaultBackendName() {
      if (serverSilent) return "none: this page's own server did not answer";
      if (!serverKnown) return 'looking for your node…';
      return document.getElementById('network').value === serverNetwork
        ? 'your node, through server.py (default)' : 'mempool.space (default)';
    }

    function updateBackendSummary() {
      const net = document.getElementById('network').value;
      const override = getBackendOverride(net);
      const summaryEl = document.getElementById('backendSummary');
      updateBroadcastButton();  // it names the backend too
      showSilence();
      if (!override) { summaryEl.textContent = defaultBackendName(); return; }
      try { summaryEl.textContent = new URL(override).host; }
      catch { summaryEl.textContent = override; }
    }

    // While this page's own server is silent, the Backend section says what to do. It
    // does not open by itself: that would move the page.
    function showSilence() {
      const statusEl = document.getElementById('backendStatus'), said = statusEl.textContent;
      if (backendDecided() || !serverSilent) {
        if (said.endsWith(NO_SERVER_ANSWER_BACKEND)) statusEl.textContent = '';
        return;
      }
      if (!said || said === 'Removed.') statusEl.textContent = `${said} ${NO_SERVER_ANSWER_BACKEND}`.trim();
    }

    const CHECKING_BACKEND = 'Checking backend...';
    // Another tab applied or removed a Backend (key null: it cleared everything).
    window.addEventListener('storage', (e) => {
      const net = document.getElementById('network').value;
      if (window.__OFFLINE_BUILD__ || (e.key !== null && e.key !== backendStorageKey(net))) return;
      const input = document.getElementById('backendUrl'), statusEl = document.getElementById('backendStatus');
      if (statusEl.textContent !== CHECKING_BACKEND) {  // an Apply in this tab still says how it went
        statusEl.textContent = '';  // it was about the server before
        if (document.activeElement !== input) input.value = getBackendOverride(net) || '';
      }
      updateBackendSummary();
      fetchFeeRates();
    });

    // Loads the saved override (if any) for the currently selected network
    // into the input -- called at init and on every network switch.
    function loadBackendForNetwork() {
      backendAttempt++;
      const net = document.getElementById('network').value;
      document.getElementById('backendUrl').value = getBackendOverride(net) || '';
      document.getElementById('backendStatus').textContent = '';
      updateBackendSummary();
    }

    // Bumped by everything that sets the Backend box. A probe that answers after
    // that belongs to another network or address and must not say or save anything.
    let backendAttempt = 0;

    async function applyBackendOverride() {
      const attempt = ++backendAttempt;
      const net = document.getElementById('network').value;
      const input = document.getElementById('backendUrl');
      const statusEl = document.getElementById('backendStatus');
      const raw = input.value.trim();

      if (!raw) {
        resetBackendOverride();
        return;
      }

      const validated = validateBackendOrigin(raw);
      if (validated.error) { statusEl.textContent = validated.error; return; }

      statusEl.textContent = CHECKING_BACKEND;
      const probe = await probeBackendUrl(validated.url);
      if (attempt !== backendAttempt) return;
      if (probe.error) {
        const notSaved = document.createElement('span');
        notSaved.className = 'not-saved';
        notSaved.textContent = 'Not saved.';
        statusEl.textContent = '';
        statusEl.append(notSaved, `\n${probe.error}`);
        return;
      }

      setBackendOverride(net, validated.url);
      input.value = validated.url;
      statusEl.textContent = `Connected. Chain tip height: ${probe.height}.`;
      updateBackendSummary();
      fetchFeeRates();
    }

    function resetBackendOverride() {
      backendAttempt++;
      const net = document.getElementById('network').value;
      setBackendOverride(net, null);
      document.getElementById('backendUrl').value = '';
      document.getElementById('backendStatus').textContent = serverKnown ? `Reset to ${defaultBackendName()}.` : 'Removed.';
      updateBackendSummary();
      fetchFeeRates();
    }

    function getMempoolBaseUrl() {
      const net = document.getElementById('network').value;
      // An explicit override always wins, also over the node behind server.py.
      const override = getBackendOverride(net);
      if (override) return override;
      if (!backendDecided()) throw undecidedError(NO_SERVER_ANSWER);  // never a guess
      if (net === serverNetwork) return '/api';
      if (net === 'testnet') return 'https://mempool.space/testnet4/api';
      if (net === 'regtest') return 'https://mempool.space/signet/api';
      return 'https://mempool.space/api';
    }

    // The same, or null while nothing is decided.
    function currentBase() {
      try { return getMempoolBaseUrl(); } catch { return null; }
    }

    // Fee rates belong to one network and backend. feeKey is the pair last asked;
    // feeRates holds its answer, null while there is none.
    let feeKey = null, feeRates = null;
    let feeSeq = 0, feeApplied = 0;

    function currentFeeKey() {
      return `${document.getElementById('network').value}|${backendDecided() ? getMempoolBaseUrl() : ''}`;
    }

    // The fastest rate fetched for the selected network and backend, or null.
    // An answer above 1000 is more likely wrong than true, so it counts as none.
    function fastestFeeRate() {
      const fastest = feeRates && feeRates.key === currentFeeKey() ? feeRates.fastest : null;
      return isUsableFeeRate(fastest) && fastest <= 1000 ? fastest : null;
    }

    // JSON can carry 0, a negative number, text, or 1e999 (read as Infinity).
    function isUsableFeeRate(rate) {
      return Number.isFinite(rate) && rate > 0;
    }

    function clearFeeRates(label) {
      feeRates = null;
      document.querySelectorAll('.fee-preset').forEach(btn => {
        delete btn.dataset.rate;
        btn.textContent = `${{ fast: 'Fast', medium: 'Med', slow: 'Slow' }[btn.dataset.speed]}: ${label}`;
      });
    }

    async function fetchFeeRates() {
      // Offline build: no mempool.space to ask. Fee rate is manual-only (see
      // the offline-init block below, which hides the preset buttons and
      // defaults the field to 1 sat/vB).
      if (window.__OFFLINE_BUILD__) return;
      if (!backendDecided()) {  // detectServer() loads them, or Backend's Apply
        if (feeRates) { feeKey = null; clearFeeRates('--'); }  // from a Backend that was just removed
        return;
      }
      const buttons = document.querySelectorAll('.fee-preset');
      const base = getMempoolBaseUrl();
      const key = currentFeeKey(), seq = ++feeSeq;
      if (key !== feeKey) {
        feeKey = key;
        clearFeeRates('--');
        // A rate set by a preset came from the old network or backend. The same
        // preset is applied again once the new rates are here. A typed one stays.
        if (document.querySelector('.fee-preset.active')) {
          document.getElementById('feeRate').value = '';
          updateOutputPercentages();
        }
      }
      // A late answer: for another network or backend, or older than one in use.
      const stale = () => key !== currentFeeKey() || seq < feeApplied;

      // Primary: mempool.space's /v1/fees/recommended shape.
      let fees = null;
      try {
        const resp = await fetch(`${base}/v1/fees/recommended`, { signal: AbortSignal.timeout(10000) });
        if (!resp.ok) throw new Error(`Fee API error: ${resp.status}`);
        const data = await resp.json();
        if (![data.fastestFee, data.halfHourFee, data.hourFee].every(isUsableFeeRate)) {
          throw new Error('Unexpected fee response shape');
        }
        fees = data;
      } catch {
        fees = null;
      }
      if (stale()) return;

      // Fallback: stock esplora's /fee-estimates -- a plain JSON map of
      // confirmation-target (string) -> sat/vB (float), e.g. {"1": 87.9,
      // "3": ..., "6": ..., "144": ..., "504": ..., "1008": ...}. A custom
      // backend (electrs, self-hosted esplora) speaks this, not mempool.space's
      // richer /v1/fees/recommended.
      if (!fees) {
        try {
          const resp = await fetch(`${base}/fee-estimates`, { signal: AbortSignal.timeout(10000) });
          if (!resp.ok) throw new Error(`fee-estimates error: ${resp.status}`);
          const est = await resp.json();
          const at = k => isUsableFeeRate(est[k]) ? est[k] : null;
          const e1 = at('1'), e3 = at('3'), e6 = at('6'), e144 = at('144'), e1008 = at('1008');
          if (e1 === null && e3 === null && e6 === null) throw new Error('Unexpected fee-estimates shape');
          fees = {
            fastestFee: Math.ceil(e1 ?? e3 ?? e6 ?? 1),
            halfHourFee: Math.ceil(e3 ?? e1 ?? e6 ?? 1),
            hourFee: Math.ceil(e6 ?? e3 ?? e1 ?? 1),
            economyFee: Math.ceil(e144 ?? e6 ?? 1),
            minimumFee: Math.ceil(e1008 ?? 1),
          };
        } catch {
          fees = null;
        }
        if (stale()) return;
      }
      feeApplied = seq;

      if (fees) {
        // A slower tier never costs more than a faster one: Slow is applied at load.
        fees.halfHourFee = Math.min(fees.halfHourFee, fees.fastestFee);
        fees.hourFee = Math.min(fees.hourFee, fees.halfHourFee);
        feeRates = { key, fastest: fees.fastestFee };
        buttons.forEach(btn => {
          const speed = btn.dataset.speed;
          if (speed === 'fast') btn.textContent = `Fast: ${fees.fastestFee}`;
          if (speed === 'medium') btn.textContent = `Med: ${fees.halfHourFee}`;
          if (speed === 'slow') btn.textContent = `Slow: ${fees.hourFee}`;
          btn.dataset.rate = speed === 'fast' ? fees.fastestFee
            : speed === 'medium' ? fees.halfHourFee : fees.hourFee;
        });
        // Default to slow if no fee rate is set
        if (!document.getElementById('feeRate').value) {
          const preset = document.querySelector('.fee-preset.active')
            || document.querySelector('.fee-preset[data-speed="slow"]');
          if (preset) preset.click();
        }
      } else {
        // Total failure (both endpoints down/unreachable/unparsable): fall
        // back to manual entry, same as the pre-existing failure behavior.
        clearFeeRates('N/A');
      }
    }

    // Clear the fetch input after a successful fetch -- but only if it still
    // holds the value that was fetched. The fetch awaits network round trips,
    // and the user may already have typed the next address/WIF/xpub into the
    // field; unconditionally clearing it here would silently discard that.
    function clearFetchInputIfStill(fetchedValue) {
      const el = document.getElementById('fetchAddress');
      if (el.value.trim() === fetchedValue) el.value = '';
    }

    async function fetchUtxos() {
      const address = document.getElementById('fetchAddress').value.trim();
      const statusEl = document.getElementById('fetchStatus');
      const net = getSelectedNetwork();

      if (!address) { statusEl.textContent = 'Enter an address, a private key or a wallet public key.'; return; }
      endRemovalUndo(true);

      // Dispatch: xpub scan vs WIF vs single-address fetch
      if (address.startsWith('[')) {  // a key with its origin; see readKeyWithOrigin()
        const origin = readKeyWithOrigin(address);
        if (!origin.error) return openHdImport(origin.xpub, { ...origin, entered: address });
        if (!origin.isPublic) document.getElementById('fetchAddress').value = '';
        showKeyRefusal(origin.error);
        return;
      }
      if (isExtendedKey(address)) { return openHdImport(address); }
      if (isWif(address)) { return fetchUtxosFromWif(address); }

      if (!validateBitcoinAddress(address, net)) { statusEl.textContent = 'Invalid address for selected network.'; return; }

      statusEl.textContent = 'Looking for coins...';

      const lookup = beginLookup();
      let added = false;
      try {
        if (!backendDecided()) {
          statusEl.textContent = 'Looking for your node…';
          await serverReady(true);
          if (lookup.stale()) return lookup.cancelled(LOOKUP_CANCELLED);
        }
        const base = getMempoolBaseUrl();
        statusEl.textContent = 'Looking for coins...' + scanStatusHint(base);
        const fetched = await fetchAddressUtxos(base, address);
        if (lookup.stale()) return lookup.cancelled(LOOKUP_CANCELLED);

        if (fetched.length === 0) {
          statusEl.textContent = 'No coins found for this address.';
          return;
        }

        const onPage = outpointsOnPage();
        const utxos = fetched.filter(u => !onPage.has(`${u.txid}:${u.vout}`));
        const skipNote = skippedUtxoNote(fetched.length - utxos.length);
        if (utxos.length === 0) {
          statusEl.textContent = 'No new coins added.' + skipNote;
          return;
        }

        // Derive scriptPubKey from the address
        const scriptPubKey = Buffer.from(
          bitcoin.address.toOutputScript(address, net)
        ).toString('hex');

        // Remove empty input rows before adding fetched UTXOs
        removeEmptyInputRows();

        // Add source label with total
        const totalSats = utxos.reduce((sum, u) => sum + u.value, 0);
        const totalBtc = (totalSats / 1e8).toFixed(8).replace(/\.?0+$/, '');
        const label = document.createElement('div');
        label.className = 'utxo-source-label';
        label.appendChild(document.createTextNode('From: ' + address + ' '));
        const span = document.createElement('span');
        span.style.cssText = 'float:right;color:#f7931a;font-weight:bold;';
        span.textContent = `${totalBtc} BTC (${plural(utxos.length, 'coin')})`;
        label.appendChild(span);
        document.getElementById('utxoContainer').appendChild(label);

        // Add each UTXO as a compact fetched row
        for (const utxo of utxos) {
          addFetchedInput(utxo.txid, utxo.vout, utxo.value, scriptPubKey, address);
        }
        added = true;

        // A head start for Create, which retries what fails here.
        if (!isWitnessScript(scriptPubKey)) {
          statusEl.textContent = `Added ${plural(utxos.length, 'coin')}. Checking the coins...` + skipNote;
          await fetchPrevTxs(utxos.map(u => u.txid), lookup.stale, { base, retries: 0 });
          if (lookup.stale()) return;  // the rows added above are already gone
        }

        statusEl.textContent = `Added ${plural(utxos.length, 'coin')}.` + skipNote;
        clearFetchInputIfStill(address);
        updateFeeCalc();
        updateOutputPercentages();
        updateStepLayout();
      } catch (err) {
        if (lookup.stale()) {
          if (!added) lookup.cancelled(LOOKUP_CANCELLED);
          return;
        }
        statusEl.textContent = err.tooMany || err.noServer ? err.message : `Error: ${err.message}`;
      }
    }

    // Scans one chain (0=receive, 1=change) for one address type using gap limit
    // ---------------- HD wallet import (xpub / ypub / zpub) ----------------
    // Deriving addresses from an extended key is local and free; only UTXO
    // lookups cost mempool.space requests. So instead of a blind gap-limit
    // scan (up to ~80 requests per key, silent stop at index 20, change
    // addresses buried), pasting an extended key opens a picker: choose the
    // address type, tick the addresses you own (receive AND change, unlimited
    // depth), and ONLY those are looked up.
    const HD_TYPES = {
      p2wpkh: { label: 'Native SegWit', hint: 'bc1q… · BIP84 · most wallets today', purpose: 84 },
      p2tr:   { label: 'Taproot',       hint: 'bc1p… · BIP86', purpose: 86 },
      'p2sh-p2wpkh': { label: 'Nested SegWit', hint: '3… · BIP49 · older wallets', purpose: 49 },
    };
    const HD_PAGE = 20;
    const hd = { xpub: null, xfp: '', entered: null, node: null, depth: 0, coinType: 0, types: [], type: null,
                 chain: 0, shown: HD_PAGE, selected: new Set(), busy: false };

    // What is wrong with a key of this network while another one is selected, or null
    function extendedKeyNetworkError(isTestnet) {
      const isMainnetSelected = (getSelectedNetwork() === bitcoin.networks.bitcoin);
      if (isTestnet && isMainnetSelected) return 'Testnet extended key but mainnet selected. Switch network.';
      if (!isTestnet && !isMainnetSelected) return 'Mainnet extended key but testnet/regtest selected. Switch network.';
      return null;
    }

    // origin: what readKeyWithOrigin() found out, and the text of the field it came from
    function openHdImport(xpubStr, origin = {}) {
      const statusEl = document.getElementById('fetchStatus');
      // A string can look like an extended key (right prefix) and still be
      // invalid base58check; without this the throw was silent and the user
      // got no feedback at all.
      let canonical, isTestnet;
      try {
        ({ key: canonical, isTestnet } = normalizeExtendedKey(xpubStr));
      } catch (e) {
        statusEl.textContent = 'Invalid extended public key.';
        return;
      }
      const wrongNetwork = extendedKeyNetworkError(isTestnet);
      if (wrongNetwork) {
        statusEl.textContent = wrongNetwork;
        return;
      }
      const versionHex = getOriginalVersionHex(xpubStr);
      const addressTypes = XPUB_ADDRESS_TYPES.get(versionHex);
      if (!addressTypes) {
        statusEl.textContent = 'Unsupported extended key type.';
        return;
      }
      const bip32Net = isTestnet ? bitcoin.networks.testnet : bitcoin.networks.bitcoin;
      hd.xpub = xpubStr;
      hd.xfp = origin.xfp || '';
      hd.entered = origin.entered || xpubStr;
      hd.node = bip32.fromBase58(canonical, bip32Net);
      hd.depth = hd.node.depth;
      hd.coinType = isTestnet ? 1 : 0;
      hd.types = origin.types || addressTypes.map(t => t.type);
      hd.type = null; hd.chain = 0; hd.shown = HD_PAGE; hd.selected = new Set(); hd.busy = false;
      statusEl.textContent = '';
      hdShowStatus('');
      document.getElementById('hdImportXpubShort').textContent = xpubStr.slice(0, 10) + '…' + xpubStr.slice(-6);
      document.getElementById('hdImportOverlay').style.display = 'flex';
      if (hd.types.length === 1) { hdPickType(hd.types[0]); return; }
      // Ambiguous prefix (xpub/tpub): ask which type this wallet uses, and
      // show each type's real first address so the user can match it against
      // what their wallet app displays.
      document.getElementById('hdImportStepType').style.display = '';
      document.getElementById('hdImportStepList').style.display = 'none';
      const cards = document.getElementById('hdTypeCards');
      cards.innerHTML = '';
      hd.types.forEach(t => {
        const meta = HD_TYPES[t];
        const addr0 = hdDerive(t, 0, 0).address;
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'btn-secondary hd-type-card';
        b.style.cssText = 'text-align:left; margin:0; padding:0.7rem 0.9rem;';
        b.innerHTML = `<strong>${meta.label}</strong> <span style="color:var(--text-secondary);font-size:0.8rem;">${meta.hint}</span>` +
          `<div style="font-family:'Courier New',monospace;font-size:0.75rem;color:var(--text-secondary);margin-top:0.2rem;">first: ${addr0.slice(0, 24)}…</div>`;
        b.onclick = () => hdPickType(t);
        cards.appendChild(b);
      });
    }

    // wallet: any {node, depth, coinType, type} -- the open dialog's `hd` state
    // or a remembered import from hdWallets.
    function hdDeriveFrom(wallet, type, chain, index) {
      const child = wallet.node.derive(chain).derive(index);
      const pubkey = Buffer.from(child.publicKey);
      return { address: pubkeyToAddress(pubkey, type, getSelectedNetwork()), pubkey, chain, index };
    }
    function hdDerive(type, chain, index) { return hdDeriveFrom(hd, type, chain, index); }

    // Derivation path of one address for HW wallet key origin:
    //   account key (depth 3, hardened child number) -> m/purpose'/coin'/account'/c/i
    //   master key (depth 0) -> m/c/i
    //   anything else -> relative c/i: the key does not say where it sits below
    //   the master. isFullKeyPath() keeps those out of PSBTs until the user
    //   completes the path on the row.
    function hdFullPathFor(wallet, chain, index) {
      const account = wallet.node.index - 0x80000000;  // the key's own BIP32 child number
      if (wallet.depth === 3 && account >= 0) {
        return `m/${HD_TYPES[wallet.type].purpose}'/${wallet.coinType}'/${account}'/${chain}/${index}`;
      }
      if (wallet.depth === 0) return `m/${chain}/${index}`;
      return `${chain}/${index}`;
    }
    function hdFullPath(chain, index) { return hdFullPathFor(hd, chain, index); }

    // Keeps an imported wallet resolvable after the dialog moves on to another
    // xpub. `search` addresses per chain are searched for a change address.
    function rememberHdWallet(maxIndex) {
      const key = `${hd.xpub}|${hd.type}`;
      const prev = hdWallets.get(key);
      hdWallets.set(key, {
        xpub: hd.xpub, node: hd.node, depth: hd.depth, coinType: hd.coinType, type: hd.type,
        search: Math.max(40, hd.shown, maxIndex + 1 + HD_PAGE, prev ? prev.search : 0),
        derived: null,  // address -> {chain, index, pubkey}, filled on first lookup
      });
    }

    function hdPickType(t) {
      hd.type = t;
      document.getElementById('hdImportStepType').style.display = 'none';
      const step = document.getElementById('hdImportStepList');
      step.style.display = 'flex'; step.style.flexDirection = 'column';
      document.getElementById('hdTypeBadge').textContent = HD_TYPES[t].label;
      hdRenderList();
    }

    function hdRenderList() {
      document.querySelectorAll('.hd-chain').forEach(b => {
        const active = parseInt(b.dataset.chain) === hd.chain;
        b.style.background = active ? 'var(--btc-orange)' : '';
        b.style.color = active ? 'var(--on-orange)' : '';
      });
      const list = document.getElementById('hdAddrList');
      list.innerHTML = '';
      let allShownSelected = hd.shown > 0;
      for (let i = 0; i < hd.shown; i++) {
        const d = hdDerive(hd.type, hd.chain, i);
        const key = `${hd.chain}/${i}`;
        if (!hd.selected.has(key)) allShownSelected = false;
        const row = document.createElement('label');
        row.className = 'hd-addr-row';
        row.style.cssText = 'display:flex; align-items:center; gap:0.6rem; padding:0.42rem 1.2rem; cursor:pointer; border-bottom:1px solid rgba(255,255,255,0.05); font-size:0.85rem;';
        row.innerHTML = `<input type="checkbox" style="width:auto;" ${hd.selected.has(key) ? 'checked' : ''}>` +
          `<span style="color:var(--text-secondary); font-family:'Courier New',monospace; width:3.2rem; flex:0 0 auto;">${key}</span>` +
          `<span class="hd-addr"></span>`;
        setAddress(row.querySelector('.hd-addr'), d.address);
        row.querySelector('input').addEventListener('change', (e) => {
          e.target.checked ? hd.selected.add(key) : hd.selected.delete(key);
          hdCounts();
        });
        list.appendChild(row);
      }
      document.getElementById('hdSelectPage').checked = allShownSelected;
      hdCounts();
    }

    function hdCounts() {
      const n = hd.selected.size;
      document.getElementById('hdSelCount').textContent = n ? `${n} selected` : '';
      const go = document.getElementById('hdImportGo');
      if (!hd.busy) {
        go.textContent = `Import ${n} address${n === 1 ? '' : 'es'}`;
        go.disabled = n === 0;
        go.classList.toggle('nothing-selected', n === 0);
      }
    }

    // #fetchStatus sits behind the dialog's overlay, so anything the user must
    // read while the dialog stays open is repeated inside it.
    function hdShowStatus(text) {
      const el = document.getElementById('hdImportStatus');
      el.textContent = text;
      el.style.display = text ? 'block' : 'none';
    }

    const HD_RETRIES = 2;
    const HD_RETRY_DELAY = 400;
    async function lookupWithRetry(base, address, moved) {
      for (let attempt = 0; ; attempt++) {
        try {
          return await fetchAddressUtxos(base, address);
        } catch (err) {
          // A timed-out node scan already took minutes; do not repeat it unasked.
          const slowScan = scansSlowly(base) && err.name === 'TimeoutError';
          if (err.malformed || err.tooMany || slowScan || attempt >= HD_RETRIES) throw err;
          await new Promise(r => setTimeout(r, HD_RETRY_DELAY));
          if (moved()) throw err;
        }
      }
    }

    function hdCloseDialog() {
      document.getElementById('hdImportOverlay').style.display = 'none';
      hd.busy = false;
    }

    // Cancel and the close button. A running import sees that hd.selected is no
    // longer its own Set and adds nothing. It is reported here, not when the
    // last answer arrives, so the old import gives up the status line.
    function hdCancelDialog() {
      if (hd.busy) {
        hd.selected = new Set();
        latestLookup++;
        document.getElementById('fetchStatus').textContent = 'Import cancelled. Nothing was added.';
      }
      hdCloseDialog();
    }

    // The fingerprint that came with a scanned or pasted key, as if the user had typed it. One
    // that is on the page already stays; the difference is told. Returns what to add to the status,
    // on a line of its own.
    function takeHdFingerprint(xpub, xfp) {
      if (!xfp) return '';
      if (/^0+$/.test(xfp)) {  // what some wallets write when they do not know it
        return hdFingerprints.has(xpub) ? '' : '\nThis key came without the master fingerprint: type it above the coins.';
      }
      const labels = [...document.querySelectorAll('.utxo-source-label[data-xpub-source]')]
        .filter(label => label.getAttribute('data-xpub-source') === xpub).map(label => label.querySelector('.xpub-xfp'));
      const rows = [...document.querySelectorAll('#utxoContainer [data-utxo]')]
        .filter(row => row.querySelector('.hw-xpub')?.value.trim() === xpub).map(row => row.querySelector('.hw-xfp'));
      const typed = [hdFingerprints.get(xpub), ...[...labels, ...rows].map(field => field?.value.trim())]
        .find(value => value && value.toLowerCase() !== xfp);
      if (typed) {
        return `\n⚠ This key came with the fingerprint ${xfp}, but this page already has another one for this wallet. ` +
          'That one was kept: check it, or the device will not sign.';
      }
      setHdFingerprint(xpub, xfp);
      labels.filter(field => field && !field.value.trim()).forEach(field => {
        field.value = xfp;
        field.dispatchEvent(new Event('input'));  // to the rows under it
      });
      return '';
    }

    // Factored: one source label per chain group of an import. Stamped with
    // the xpub so a fingerprint typed into any label mirrors to every label
    // of the same wallet and the rows under them.
    function addXpubSourceLabel(xpubStr, groupText, sats, utxoCount) {
      const btc = (sats / 1e8).toFixed(8).replace(/\.?0+$/, '');
      const label = document.createElement('div');
      label.className = 'utxo-source-label';
      label.setAttribute('data-xpub-source', xpubStr);
      const shortXpub = xpubStr.slice(0, 8) + '…' + xpubStr.slice(-6);
      const head = document.createElement('div');
      head.appendChild(document.createTextNode(
        `From: ${shortXpub} (${groupText}) `));
      const amt = document.createElement('span');
      amt.style.cssText = 'float:right;color:#f7931a;font-weight:bold;';
      amt.textContent = `${btc} BTC (${plural(utxoCount, 'coin')})`;
      head.appendChild(amt);
      label.appendChild(head);
      const xfpWrap = document.createElement('div');
      xfpWrap.style.marginTop = '0.3rem';
      const xfpInp = document.createElement('input');
      xfpInp.className = 'xpub-xfp';
      xfpInp.placeholder = 'Master fingerprint (8 hex, e.g. aabbccdd)';
      xfpInp.style.cssText = 'width:200px;font-size:0.82rem;padding:0.2rem 0.4rem;background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.15);border-radius:4px;color:var(--text-primary);';
      xfpWrap.appendChild(xfpInp);
      label.appendChild(xfpWrap);
      document.getElementById('utxoContainer').appendChild(label);
      const xfpInput = label.querySelector('.xpub-xfp');
      // Re-import of a wallet whose fingerprint is already known: show it.
      xfpInput.value = hdFingerprints.get(xpubStr) || '';
      xfpInput.addEventListener('input', () => {
        const val = xfpInput.value.trim();
        let el = label.nextElementSibling;
        while (el && !el.classList.contains('utxo-source-label')) {
          if (el.hasAttribute('data-utxo')) {
            // Only this wallet's rows: a manual row can sit below the label too.
            const hwXfp = el.querySelector('.hw-xfp');
            const hwXpub = el.querySelector('.hw-xpub');
            if (hwXfp && hwXpub && hwXpub.value.trim() === xpubStr) hwXfp.value = val;
          }
          el = el.nextElementSibling;
        }
        setHdFingerprint(xpubStr, val);
        document.querySelectorAll('.utxo-source-label[data-xpub-source]').forEach(other => {
          if (other === label) return;
          if (other.getAttribute('data-xpub-source') !== xpubStr) return;
          const otherXfp = other.querySelector('.xpub-xfp');
          if (otherXfp && otherXfp.value !== xfpInput.value) {
            otherXfp.value = xfpInput.value;
            otherXfp.dispatchEvent(new Event('input'));
          }
        });
      });
      return label;
    }

    // Fetches UTXOs for EXACTLY the selected addresses -- nothing else ever
    // is asked of the backend. Small batches with a delay for rate limiting.
    async function importHdAddresses() {
      if (hd.busy || hd.selected.size === 0) return;
      const statusEl = document.getElementById('fetchStatus');
      const net = getSelectedNetwork();
      const go = document.getElementById('hdImportGo');
      hd.busy = true; go.disabled = true;
      hdShowStatus('');
      // openHdImport() and hdCancelDialog() make a new Set, so this tells whether
      // the dialog was cancelled or reopened (for another key, say) while this
      // import was in flight.
      const session = hd.selected;
      const lookup = beginLookup();
      const stopped = () => hd.selected !== session || lookup.stale();
      const entries = [...hd.selected]
        .map(k => { const [c, i] = k.split('/').map(Number); return hdDerive(hd.type, c, i); })
        .sort((a, b) => a.chain - b.chain || a.index - b.index);
      try {
        if (!backendDecided()) {
          go.textContent = 'Looking for your node…';
          await serverReady(true);  // the loop below does not start if stopped()
        }
        const base = getMempoolBaseUrl();
        // Once the Backend has changed, the old one is asked for nothing more.
        let left = false;
        const moved = () => left ||= currentBase() !== base;
        // server.py looks UTXOs up with bitcoind's scantxoutset, which
        // allows only one scan at a time.
        const BATCH = isPageServer(base) ? 1 : 5, DELAY = 200;
        const found = [], empty = [], failed = [];
        const seen = new Set();
        let i = 0;
        for (; i < entries.length && !stopped() && !moved(); i += BATCH) {
          go.textContent = `Checking ${Math.min(i + BATCH, entries.length)}/${entries.length}…`
            + scanStatusHint(base);
          const batch = entries.slice(i, i + BATCH);
          const responses = await Promise.allSettled(batch.map(e => lookupWithRetry(base, e.address, moved)));
          responses.forEach((r, j) => {
            const e = batch[j];
            const path = `${e.chain}/${e.index}`;
            if (r.status === 'rejected') {
              failed.push({ path, reason: r.reason.message, tooMany: r.reason.tooMany });
              return;
            }
            const keys = r.value.map(u => `${u.txid}:${u.vout}`);
            const repeated = keys.find(k => seen.has(k));
            if (repeated) {
              failed.push({ path, reason: `Malformed response: duplicate coin ${repeated}` });
              return;
            }
            keys.forEach(k => seen.add(k));
            if (r.value.length > 0) found.push({ ...e, utxos: r.value });
            else empty.push(path);
          });
          if (i + BATCH < entries.length) await new Promise(r => setTimeout(r, DELAY));
        }
        const notAsked = entries.slice(i).map(e => ({ path: `${e.chain}/${e.index}`, notAsked: true }));
        failed.push(...notAsked);  // stays ticked, like the others
        // Previous transactions, before any row is added: this is the last
        // await, so an import is either cancelled whole or added whole.
        // Only nested SegWit uses them, and Create retries what fails here.
        if (!stopped() && hd.type === 'p2sh-p2wpkh') {
          await fetchPrevTxs(found.flatMap(f => f.utxos.map(u => u.txid)), stopped, { base, retries: 0 });
        }
        // Rows are labelled from `hd` (key, type, path) and the selected
        // network. If either changed during the lookups, these results belong
        // to another wallet: adding them would attach the wrong key origin.
        // After a reset they belong to a page that no longer exists.
        if (stopped()) {
          lookup.cancelled('Import cancelled: the wallet key or network changed, or the page was reset, ' +
            'while it was running. Nothing was added.');
          if (hd.selected === session) hdCloseDialog();
          return;
        }
        // Drop rows already on the page; totals cover only what gets added.
        const onPage = outpointsOnPage();
        let skipped = 0;
        const adding = [];
        for (const f of found) {
          const utxos = f.utxos.filter(u => !onPage.has(`${u.txid}:${u.vout}`));
          skipped += f.utxos.length - utxos.length;
          if (utxos.length) adding.push({ ...f, utxos });
        }
        if (adding.length) removeEmptyInputRows();
        let totalUtxoCount = 0, totalSats = 0;
        // Remember every selected HD address's origin (even empty) so a later
        // change/self-send to one of them can carry genuine derivation.
        const xfpNote = takeHdFingerprint(hd.xpub, hd.xfp);
        rememberHdWallet(Math.max(...entries.map(e => e.index)));
        for (const entry of entries) {
          rememberAddressOrigin(entry.address, {
            xfp: '', // joined on read once the label's fingerprint is typed
            derivationPath: hdFullPath(entry.chain, entry.index),
            pubkey: Buffer.from(entry.pubkey).toString('hex'),
            xpub: hd.xpub,
          });
        }
        for (const chain of [0, 1]) {
          const group = adding.filter(f => f.chain === chain);
          if (!group.length) continue;
          const groupSats = group.reduce((s, f) => s + f.utxos.reduce((ss, u) => ss + u.value, 0), 0);
          const groupCount = group.reduce((s, f) => s + f.utxos.length, 0);
          addXpubSourceLabel(hd.xpub, `${hd.type} ${chain === 0 ? 'receive' : 'change'}`, groupSats, groupCount);
          for (const entry of group) {
            const scriptPubKey = Buffer.from(bitcoin.address.toOutputScript(entry.address, net)).toString('hex');
            const fullPath = hdFullPath(entry.chain, entry.index);
            const pubHex = Buffer.from(entry.pubkey).toString('hex');
            for (const utxo of entry.utxos) {
              addFetchedInput(utxo.txid, utxo.vout, utxo.value, scriptPubKey, entry.address,
                { xpub: hd.xpub, path: fullPath, pubkey: pubHex });
              totalUtxoCount++; totalSats += utxo.value;
            }
          }
        }
        // Selected-but-empty addresses are reported, so picking the wrong
        // type or wallet is visible immediately instead of a silent zero.
        const emptyNote = empty.length
          ? ` No coins on: ${empty.slice(0, 8).join(', ')}${empty.length > 8 ? ` +${empty.length - 8} more` : ''}.`
          : '';
        const skipNote = skippedUtxoNote(skipped);
        // Asking again cannot help an address with too many coins.
        const full = failed.filter(f => f.tooMany), retry = failed.filter(f => !f.tooMany && !f.notAsked);
        const failNote = (failed.length ? '⚠ ' : '') +
          (full.length ? `${tooManyCoins(full.map(f => f.path).join(', '), full[0].tooMany, full.length > 1)} ` : '') +
          (retry.length ? `Could not check: ${retry.map(f => `${f.path} (${f.reason})`).join(', ')}. ` +
            `These may hold funds. Press Import to retry ${full.length ? shortList(retry.map(f => f.path)) : 'them'}. ` : '') +
          (notAsked.length ? `Not looked up, because the server under Backend changed meanwhile: ${shortList(notAsked.map(f => f.path))}. ` +
            'These may hold funds. Press Import again to look them up. ' : '');
        if (totalUtxoCount === 0) {
          let summary;
          if (skipped) summary = 'No new coins added.' + skipNote;
          else if (failed.length) summary = 'Nothing was imported.';
          else summary = `No coins found on the ${plural(entries.length, 'selected address', 'selected addresses')}.`;
          statusEl.textContent = failNote + summary + emptyNote;
        } else {
          const totalBtc = (totalSats / 1e8).toFixed(8).replace(/\.?0+$/, '');
          statusEl.textContent = failNote + `Imported ${plural(totalUtxoCount, 'coin')} (${totalBtc} BTC) from ` +
            `${adding.length} of ${plural(entries.length, 'selected address', 'selected addresses')}.` + skipNote + emptyNote;
          if (!failed.length) clearFetchInputIfStill(hd.entered);
        }
        const shown = statusEl.textContent;
        statusEl.textContent += xfpNote;  // not in the dialog: it would push Import off a small screen
        updateFeeCalc();
        updateOutputPercentages();
        updateStepLayout();
        if (!failed.length) { hdCloseDialog(); return; }
        // Keep the dialog open with only the failed addresses ticked, so the
        // next Import retries those and nothing else.
        hd.busy = false;
        hd.selected = new Set(failed.map(f => f.path));
        if (![...hd.selected].some(k => k.startsWith(`${hd.chain}/`))) {
          hd.chain = Number(failed[0].path.split('/')[0]);
        }
        hdRenderList();
        hdShowStatus(shown);
      } catch (err) {
        if (err.noServer && lookup.stale()) lookup.cancelled(LOOKUP_CANCELLED);
        else statusEl.textContent = err.noServer ? err.message : 'Error: ' + err.message;
        if (hd.selected !== session) return;
        hdShowStatus(statusEl.textContent);
        hd.busy = false; hdCounts();
      }
    }

    document.querySelectorAll('.hd-chain').forEach(b => b.addEventListener('click', () => {
      if (hd.busy) return;
      hd.chain = parseInt(b.dataset.chain); hdRenderList();
    }));
    document.getElementById('hdLoadMore').addEventListener('click', () => { hd.shown += HD_PAGE; hdRenderList(); });
    document.getElementById('hdSelectPage').addEventListener('change', (e) => {
      for (let i = 0; i < hd.shown; i++) {
        const key = `${hd.chain}/${i}`;
        e.target.checked ? hd.selected.add(key) : hd.selected.delete(key);
      }
      hdRenderList();
    });
    document.getElementById('hdImportClose').onclick = document.getElementById('hdImportCancel').onclick = hdCancelDialog;
    document.getElementById('hdImportGo').onclick = importHdAddresses;

    async function fetchUtxosFromWif(wif) {
      const statusEl = document.getElementById('fetchStatus');
      const net = getSelectedNetwork();

      let keyPair;
      try {
        keyPair = ECPair.fromWIF(wif, net);
      } catch (e) {
        statusEl.textContent = 'Invalid WIF for selected network.';
        return;
      }

      // Clear WIF from input immediately
      document.getElementById('fetchAddress').value = '';

      const pubkey = Buffer.from(keyPair.publicKey);

      // Derive both P2WPKH and P2TR addresses
      const p2wpkhAddr = bitcoin.payments.p2wpkh({ pubkey, network: net }).address;
      const p2trAddr = pubkeyToAddress(pubkey, 'p2tr', net);
      const addresses = [
        { addr: p2wpkhAddr, type: 'P2WPKH' },
        { addr: p2trAddr, type: 'P2TR' },
      ];

      statusEl.textContent = 'Looking for the coins of this private key...';

      const lookup = beginLookup();
      try {
        if (!backendDecided()) {
          statusEl.textContent = 'Looking for your node…';
          await serverReady(true);
          if (lookup.stale()) return lookup.cancelled(LOOKUP_CANCELLED);
        }
        const base = getMempoolBaseUrl();
        // Look up and validate BOTH address types before adding anything.
        const results = [];
        const seen = new Set();
        for (const { addr, type } of addresses) {
          if (currentBase() !== base) {  // the old server is asked for nothing more
            throw Object.assign(new Error("This key's Taproot address was not looked up, because the server under Backend " +
              'changed meanwhile. Nothing was added. Enter the key again and press "Find coins".'), { wholeSentence: true });
          }
          statusEl.textContent = `Looking for ${type} coins...` + scanStatusHint(base);
          try {
            const utxos = await fetchAddressUtxos(base, addr);
            if (lookup.stale()) return lookup.cancelled(LOOKUP_CANCELLED);
            for (const u of utxos) {
              const key = `${u.txid}:${u.vout}`;
              if (seen.has(key)) throw new Error(`Malformed response: duplicate coin ${key}`);
              seen.add(key);
            }
            results.push({ addr, type, utxos });
          } catch (e) {
            const kind = type === 'P2TR' ? 'Taproot' : 'Native SegWit';
            throw Object.assign(new Error((e.tooMany ? tooManyCoins(`This key's ${kind} address`, e.tooMany)
              : `Could not look up this key's ${kind} address: ${e.message}.`) + ' Nothing was added.'),
              { wholeSentence: true });
          }
        }

        const onPage = outpointsOnPage();
        let skipped = 0;
        for (const r of results) {
          const fresh = r.utxos.filter(u => !onPage.has(`${u.txid}:${u.vout}`));
          skipped += r.utxos.length - fresh.length;
          r.utxos = fresh;
        }
        const skipNote = skippedUtxoNote(skipped);
        if (results.some(r => r.utxos.length > 0)) removeEmptyInputRows();

        let totalUtxoCount = 0;
        let totalSatsFound = 0;

        for (const { addr, type, utxos } of results) {
          if (utxos.length > 0) {
            const scriptPubKey = Buffer.from(
              bitcoin.address.toOutputScript(addr, net)
            ).toString('hex');

            const totalSats = utxos.reduce((sum, u) => sum + u.value, 0);
            const totalBtc = (totalSats / 1e8).toFixed(8).replace(/\.?0+$/, '');
            const label = document.createElement('div');
            label.className = 'utxo-source-label';
            label.appendChild(document.createTextNode(`From: ${addr} (${type}) `));
            const span = document.createElement('span');
            span.style.cssText = 'float:right;color:#f7931a;font-weight:bold;';
            span.textContent = `${totalBtc} BTC (${plural(utxos.length, 'coin')})`;
            label.appendChild(span);
            document.getElementById('utxoContainer').appendChild(label);

            for (const utxo of utxos) {
              addFetchedInput(utxo.txid, utxo.vout, utxo.value, scriptPubKey, addr, null, wif);
              totalUtxoCount++;
              totalSatsFound += utxo.value;
            }
          }
        }

        if (totalUtxoCount === 0) {
          statusEl.textContent = skipped ? 'No new coins added.' + skipNote : 'No coins found for this private key.';
          return;
        }

        const totalBtc = (totalSatsFound / 1e8).toFixed(8).replace(/\.?0+$/, '');
        statusEl.textContent = `Added ${plural(totalUtxoCount, 'coin')} (${totalBtc} BTC) from this private key.` + skipNote;
        updateFeeCalc();
        updateOutputPercentages();
        updateStepLayout();
      } catch (err) {
        if (lookup.stale()) return lookup.cancelled(LOOKUP_CANCELLED);
        // The key was taken out of the field at the start.
        if (err.noServer) {
          statusEl.textContent = err.nowPublic ? `${USES_MEMPOOL_SPACE} Enter the key again to go on.` : NO_SERVER_ANSWER_WIF;
        }
        else statusEl.textContent = err.wholeSentence ? err.message : 'Error: ' + err.message;
      }
    }

    function validateBitcoinAddress(address, network) {
      try {
        // Base58 (P2PKH or P2SH)
        const decoded = bitcoin.address.fromBase58Check(address);
        if (
          (decoded.version === network.pubKeyHash || decoded.version === network.scriptHash)
        ) {
          return true;
        }
      } catch (e) {}

      try {
        const { prefix, version } = bitcoin.address.fromBech32(address);
        if (
          prefix === network.bech32 &&
          (version === 0 || version === 1)
        ) {
          return true;
        }
      } catch (e) {}

      return false;
    }

    function validateScriptPubKey(hex, network) {
      try {
        const script = hexToBytes(hex);              // ← your helper
        const addr   = bitcoin.address.fromOutputScript(script, network);
        return validateBitcoinAddress(addr, network); // ← the function you kept
      } catch (_) {
        return false; // not a recognised standard script
      }
    }


    // ── xpub → compressed public key derivation ──────────────────────

    const XPUB_VERSIONS = new Map([
      // Mainnet → xpub (0x0488b21e)
      ['0488b21e', '0488b21e'],  // xpub
      ['049d7cb2', '0488b21e'],  // ypub  (BIP49)
      ['04b24746', '0488b21e'],  // zpub  (BIP84)
      ['0295b43f', '0488b21e'],  // Ypub  (multi-sig)
      ['02aa7ed3', '0488b21e'],  // Zpub  (multi-sig)
      // Testnet → tpub (0x043587cf)
      ['043587cf', '043587cf'],  // tpub
      ['044a5262', '043587cf'],  // upub  (BIP49)
      ['045f1cf6', '043587cf'],  // vpub  (BIP84)
      ['024289ef', '043587cf'],  // Upub  (multi-sig)
      ['02575483', '043587cf'],  // Vpub  (multi-sig)
    ]);

    const TESTNET_VERSIONS = new Set([
      '043587cf','044a5262','045f1cf6','024289ef','02575483'
    ]);

    // Maps original SLIP-132 version hex → address types to derive when scanning
    const XPUB_ADDRESS_TYPES = new Map([
      // zpub / vpub → P2WPKH only (BIP84)
      ['04b24746', [{ type: 'p2wpkh', purpose: 84 }]],   // zpub
      ['045f1cf6', [{ type: 'p2wpkh', purpose: 84 }]],   // vpub
      // ypub / upub → P2SH-P2WPKH only (BIP49)
      ['049d7cb2', [{ type: 'p2sh-p2wpkh', purpose: 49 }]],  // ypub
      ['044a5262', [{ type: 'p2sh-p2wpkh', purpose: 49 }]],  // upub
      // xpub / tpub → both P2WPKH and P2TR (BIP84 + BIP86)
      ['0488b21e', [{ type: 'p2wpkh', purpose: 84 }, { type: 'p2tr', purpose: 86 }]],  // xpub
      ['043587cf', [{ type: 'p2wpkh', purpose: 84 }, { type: 'p2tr', purpose: 86 }]],  // tpub
      // Multi-sig variants — map to single-sig counterparts (limitation: can't derive multi-sig addresses)
      ['02aa7ed3', [{ type: 'p2wpkh', purpose: 84 }]],   // Zpub
      ['02575483', [{ type: 'p2wpkh', purpose: 84 }]],   // Vpub
      ['0295b43f', [{ type: 'p2sh-p2wpkh', purpose: 49 }]],  // Ypub
      ['024289ef', [{ type: 'p2sh-p2wpkh', purpose: 49 }]],  // Upub
    ]);

    function normalizeExtendedKey(key) {
      const decoded = bs58check.decode(key);
      const versionHex = Buffer.from(decoded.slice(0, 4)).toString('hex');
      const targetVersion = XPUB_VERSIONS.get(versionHex);
      if (!targetVersion) throw new Error('Unrecognized extended key type');
      const isTestnet = TESTNET_VERSIONS.has(versionHex);
      if (versionHex === targetVersion) return { key, isTestnet };
      const targetBytes = Buffer.from(targetVersion, 'hex');
      const newData = new Uint8Array(decoded.length);
      newData.set(targetBytes, 0);
      newData.set(decoded.slice(4), 4);
      return { key: bs58check.encode(newData), isTestnet };
    }

    function getRelativePath(fullPath, xpubDepth) {
      const parts = fullPath.replace(/^m\//, '').split('/');
      if (parts.length <= xpubDepth) {
        throw new Error('Path is not deeper than the xpub level');
      }
      const relative = parts.slice(xpubDepth);
      for (const p of relative) {
        if (p.endsWith("'") || p.endsWith('h') || p.endsWith('H')) {
          throw new Error("Cannot derive hardened children from an xpub");
        }
      }
      return relative.join('/');
    }

    function derivePublicKeyFromXpub(xpubStr, fullPath) {
      const { key: canonical, isTestnet } = normalizeExtendedKey(xpubStr);
      const network = isTestnet ? bitcoin.networks.testnet : bitcoin.networks.bitcoin;
      const node = bip32.fromBase58(canonical, network);
      const rel = getRelativePath(fullPath, node.depth);
      const child = node.derivePath(rel);
      return Buffer.from(child.publicKey).toString('hex');
    }

    // Returns the raw 4-byte SLIP-132 version hex before normalization
    function getOriginalVersionHex(key) {
      const decoded = bs58check.decode(key);
      return Buffer.from(decoded.slice(0, 4)).toString('hex');
    }

    // Converts a compressed public key (Buffer) to a Bitcoin address
    function pubkeyToAddress(pubkey, type, network) {
      if (type === 'p2wpkh') {
        const hash = bitcoin.crypto.hash160(pubkey);
        return bitcoin.address.toBech32(hash, 0, network.bech32);
      }
      if (type === 'p2tr') {
        // BIP341 taproot: tweak x-only key for key-path-only spending
        const xOnly = pubkey.slice(1); // strip 02/03 prefix → 32-byte x-only key
        const tweakHash = bitcoin.crypto.taggedHash('TapTweak', Buffer.from(xOnly));
        const tweaked = ecc.xOnlyPointAddTweak(xOnly, tweakHash);
        if (!tweaked) throw new Error('Taproot tweak failed');
        return bitcoin.address.toBech32(Buffer.from(tweaked.xOnlyPubkey), 1, network.bech32);
      }
      if (type === 'p2sh-p2wpkh') {
        const p2wpkh = bitcoin.payments.p2wpkh({ pubkey, network });
        return bitcoin.payments.p2sh({ redeem: p2wpkh, network }).address;
      }
      throw new Error(`Unknown address type: ${type}`);
    }

    // Returns true if the input is a valid extended public key
    function isExtendedKey(input) {
      try { normalizeExtendedKey(input); return true; }
      catch { return false; }
    }

    function isWif(input) {
      try { ECPair.fromWIF(input, getSelectedNetwork()); return true; } catch { return false; }
    }

    // WIFs live in a WeakMap keyed by the UTXO row element — never in a DOM
    // attribute (data-wif), where XSS, extensions, or inspect-element could
    // read them. data-has-wif="1" is only a boolean UI marker.
    const wifByRow = new WeakMap();
    function setRowWif(row, wif) {
      if (!row) return;
      const v = (wif || '').trim();
      if (v) {
        wifByRow.set(row, v);
        row.setAttribute('data-has-wif', '1');
      } else {
        wifByRow.delete(row);
        row.removeAttribute('data-has-wif');
      }
    }
    function getRowWif(row) {
      return (row && wifByRow.get(row)) || '';
    }
    function clearRowWif(row) { setRowWif(row, ''); }

    function syncWifUi(row) {
      if (!row) return;
      const has = !!getRowWif(row);
      const toggle = row.querySelector('.wif-toggle');
      const clearBtn = row.querySelector('.wif-clear');
      const input = row.querySelector('.wif-key');
      const fields = row.querySelector('.wif-fields');
      const open = fields && fields.classList.contains('open');
      if (toggle) {
        setToggleLabel(toggle, has, open ? 'Private key (WIF) ▾' : 'Private key (WIF) ▸');
      }
      if (clearBtn) clearBtn.style.display = has ? '' : 'none';
      if (input) {
        input.readOnly = false;
        if (has) {
          input.value = '';
          input.placeholder = 'WIF accepted — Clear key to replace';
        } else if (!input.placeholder || input.placeholder.indexOf('accepted') >= 0) {
          input.placeholder = 'Private key (WIF)';
        }
      }
    }

    function bindWifControls(row) {
      const toggle = row.querySelector('.wif-toggle');
      const fields = row.querySelector('.wif-fields');
      const input = row.querySelector('.wif-key');
      const clearBtn = row.querySelector('.wif-clear');
      if (!toggle || !fields || !input) return;
      toggle.addEventListener('click', () => {
        fields.classList.toggle('open');
        syncWifUi(row);
      });
      if (clearBtn) {
        clearBtn.addEventListener('click', () => {
          endRemovalUndo(true);
          clearRowWif(row);
          input.value = '';
          syncWifUi(row);
          inputRowsChanged();
        });
      }
      input.addEventListener('input', () => {
        const wif = input.value.trim();
        if (!wif) {
          // Empty field while typing does not clear an already-accepted key.
          return;
        }
        try {
          ECPair.fromWIF(wif, getSelectedNetwork());
          setRowWif(row, wif);
          input.value = '';
          fields.classList.remove('open');
          colourField(input, true);
          syncWifUi(row);
          updateStepLayout();
        } catch {
          colourField(input, false);
        }
      });
      syncWifUi(row);
    }

    function allUtxosHaveWif() {
      const rows = document.querySelectorAll('#utxoContainer [data-utxo]');
      if (rows.length === 0) return false;
      return Array.from(rows).every(row => !!getRowWif(row));
    }

    function someUtxosHaveWif() {
      const rows = document.querySelectorAll('#utxoContainer [data-utxo]');
      if (rows.length === 0) return false;
      const withWif = Array.from(rows).filter(row => !!getRowWif(row));
      return withWif.length > 0 && withWif.length < rows.length;
    }

    // The offline file cannot look up what a legacy coin needs, so Create refuses it and
    // sends the user to the online page for an unsigned file. This page signs that in step 2.
    function signsAddedFile() {
      return !!window.__OFFLINE_BUILD__ && allUtxosHaveWif();
    }

    function escapeHtml(s) {
      return String(s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    // Step indicator wizard functions
    function setStep(n) {
      document.querySelectorAll('.step-indicator .step').forEach(el => {
        const stepNum = parseInt(el.getAttribute('data-step'));
        el.classList.remove('active', 'done');
        if (stepNum < n) el.classList.add('done');
        else if (stepNum === n) el.classList.add('active');
      });
    }

    function showCard(id) {
      ['cardCreate', 'cardBroadcast'].forEach(c => {
        document.getElementById(c).classList.add('hidden');
      });
      document.getElementById(id).classList.remove('hidden');
      if (id === 'cardBroadcast' && finalTxHex) finalTransactionShown();
    }

    function updateStepLayout() {
      const indicator = document.getElementById('stepIndicator');
      const wifMode = allUtxosHaveWif();
      const steps = indicator.querySelectorAll('.step');
      const lines = indicator.querySelectorAll('.step-line');

      // Always 2-step: Create → Broadcast
      steps[0].querySelector('small').textContent = 'Build';
      steps[1].querySelector('small').textContent = 'Send';
      steps[1].setAttribute('data-step', '2');
      steps[1].style.display = '';
      lines[0].style.display = '';
      // Hide steps 3, 4 and extra lines
      steps[2].style.display = 'none';
      lines[1].style.display = 'none';
      steps[3].style.display = 'none';
      lines[2].style.display = 'none';

      // Show/hide combine section in broadcast card
      const combineSection = document.getElementById('combineSection');
      const broadcastSection = document.getElementById('broadcastSection');
      const addsFile = signsAddedFile();
      // A one-click transaction stands alone: it has nothing to do with a file.
      const oneClick = !!finalTxHex && !document.getElementById('combinedResult').textContent;
      document.getElementById('combineIntro').textContent = addsFile
        ? 'Only if step 1 sent you to the online page: add the file (PSBT) it made, or scan its QR code. The private keys you entered in step 1 sign it here. ' +
          'Otherwise go back to step 1 and click "Sign and review".'
        : 'Add the signed file (PSBT) from each wallet, or scan its QR code. Private keys you entered in step 1 sign by themselves.';
      document.getElementById('psbtListHeading').textContent = addsFile ? 'Files added (PSBT):' : 'Signed files added (PSBT):';
      if (wifMode) {
        const wasHidden = broadcastSection.style.display === 'none';
        combineSection.style.display = addsFile && !oneClick ? '' : 'none';
        broadcastSection.style.display = addsFile && !finalTxHex ? 'none' : '';
        // Only then: this runs on every change of the rows.
        if (wasHidden && finalTxHex) finalTransactionShown();
      } else {
        combineSection.style.display = '';
        broadcastSection.style.display = 'none';
      }

      // Update the buttons' text
      updateCreateButton();
      updateCombineButton();

      // Reset to step 1
      setStep(1);
    }

    // Shown under the clicked button while more coins than LONG_SIGNING_COINS are
    // signed, or their signatures checked, because that freezes the page.
    function showBusyNote(id, coins, does = 'signs') {
      document.getElementById(id).textContent = coins > LONG_SIGNING_COINS
        ? `The page does not respond while it ${does}. Leave this tab open.` : '';
    }

    function createLabel() {
      return allUtxosHaveWif() ? 'Sign and review (nothing is sent yet)' : 'Create transaction to sign';
    }

    // With several addresses the ticked one gets what is left after the others.
    function severalOutputs() {
      return document.querySelectorAll('#outputContainer [data-output]').length > 1;
    }
    function wipeLabel() {
      return severalOutputs() ? 'Send the rest' : 'Send everything';
    }

    // Called whenever an output row is added or removed. Changes text only.
    function updateWipeLabels() {
      const text = wipeLabel(), placeholder = severalOutputs() ? '(the rest)' : '(all)';
      document.querySelectorAll('#outputContainer [data-output]').forEach(row => {
        row.querySelector('.wipe-text').textContent = text;
        if (row.querySelector('.output-wipe').checked) row.querySelector('.output-value').placeholder = placeholder;
      });
    }

    // One Create at a time; while it looks coins up, the button shows how far it is.
    function updateCreateButton() {
      const running = creating && creating.session === pageSession ? creating : null;
      const button = document.getElementById('createPsbt');
      button.disabled = !!running;
      button.textContent = (running && running.progress) || createLabel();
      showBusyNote('createBusy', running && running.signing);
      updateRemoveButton();
    }

    function updateCombineButton() {
      const running = combining && combining.session === pageSession ? combining : null;
      const button = document.getElementById('combinePsbt');
      button.disabled = !!running;
      button.textContent = (running && running.progress) || (signsAddedFile() ? 'Sign and review' : 'Combine signatures and review');
      showBusyNote('combineBusy', running && (running.signing || running.checking), running && running.checking ? 'checks' : 'signs');
      updateRemoveButton();
    }

    // For a short label: a backend other than mempool.space is this computer or
    // this page's own server. So is the one just removed, while the default is not known.
    function serverName(base = currentBase()) {
      return base && new URL(base, location.href).hostname === 'mempool.space' ? 'mempool.space' : 'Your node';
    }

    // Signing freezes the page: 1,468 coins took 68 s. With more coins than this
    // the clicked button says so first.
    const BUSY_LABEL_COINS = 50;
    const LONG_SIGNING_COINS = 200;  // above this: a rough time, and showBusyNote()

    function signingLabel(coins) {
      const label = `Signing ${coins.toLocaleString('en-US')} coin${coins === 1 ? '' : 's'}`;
      if (coins <= LONG_SIGNING_COINS) return `${label}…`;
      const seconds = coins * 0.046;  // measured on a Mac; a phone may be slower
      const time = seconds < 20 ? 'about 10 seconds' : seconds < 45 ? 'about 30 seconds'
        : seconds <= 75 ? 'about a minute' : 'over a minute';
      return `${label}, ${time}…`;
    }

    // Resolves once the browser has painted, or after 200 ms: a tab that gets
    // hidden paints no frames. The page can change meanwhile, so call this before
    // the form is read and compare pageSession after it.
    function afterPaint() {
      if (document.hidden) return Promise.resolve();
      return new Promise(resolve => {
        setTimeout(resolve, 200);
        requestAnimationFrame(() => setTimeout(resolve, 0));  // the callback itself runs before the paint
      });
    }

    // The second click of a double-click, or one made while the page was frozen, can
    // land on a Broadcast button that was not there when it was aimed. So the button
    // is disabled until the final transaction has been on the screen this long.
    const LOOK_FIRST_MS = 700;

    // Call it where a final transaction is put on the page. Does not wait.
    function finalTransactionShown() {
      finalShown = lookFirst(updateBroadcastButton);  // stays disabled if a newer one is shown by then
      updateBroadcastButton();
    }

    // For something put on the screen now: { from }, when it may first be used, Infinity
    // until the time is over. Then `ready` is called.
    function lookFirst(ready, wait = LOOK_FIRST_MS) {
      const mine = { from: Infinity };
      afterPaint().then(() => setTimeout(() => {
        mine.from = performance.now();  // the real time: a busy page fires timers late
        ready();
      }, wait));
      return mine;
    }

    // In a hidden tab the time runs out unseen, so it starts again when the tab is shown.
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) return;
      if (finalTxHex) finalTransactionShown();
      if (dialogQueue.length) holdDialogButtons();
    });

    // The only place that sets the Broadcast button's text and whether it can be used.
    function updateBroadcastButton() {
      // A click aimed at the old destination must not send to the new one.
      const destination = broadcastDestination();
      if (destination !== destinationShown) {
        destinationShown = destination;
        if (finalTxHex) return finalTransactionShown();  // which comes back here
      }
      const button = document.getElementById('broadcastTx');
      const sending = sends.has(finalTxHex);
      button.disabled = sending || (!backendDecided() && !serverSilent) || performance.now() < finalShown.from;
      button.textContent = sending ? 'Sending…' : broadcastLabel();
      // Never in place of what a broadcast was answered, or for a transaction that may be out.
      const line = document.getElementById('broadcastResult');
      const silent = !!finalTxHex && !backendDecided() && serverSilent && !mayBeSent(finalTxHex);
      if (silent && !line.textContent) {
        line.textContent = NO_SERVER_ANSWER_BROADCAST;
        notSentShown = true;
      } else if (!silent && notSentShown) {
        notSentShown = false;
        if (line.textContent === NO_SERVER_ANSWER_BROADCAST) line.textContent = '';
      }
    }

    function mayBeSent(txHex) {
      try { return sends.has(txHex) || sentTxids.get(bitcoin.Transaction.fromHex(txHex).getId()) > 0; }
      catch { return false; }  // not a transaction: Broadcast refuses it
    }

    // Behind the disabled button: an event can still be delivered late.
    function clickedTooEarly(event) { return madeTooEarly(event, finalShown); }

    // Whether a click came before what lookFirst() returned as `shown` could be used.
    function madeTooEarly(event, shown) {
      const now = performance.now();
      if (now < shown.from) return true;
      // Queued clicks arrive at once when the page is free again. A minute later an
      // early time can only be a wrong clock, which must not block the button for good.
      const made = event ? event.timeStamp : 0;
      return made > 0 && made < shown.from && now - shown.from < 60000;
    }

    function resetAll() {
      endPageSession();  // running lookups must not add rows to the new page
      // Drop the keys while the rows can still be found, then the rows
      const utxoContainer = document.getElementById('utxoContainer');
      utxoContainer.querySelectorAll('[data-utxo]').forEach(clearRowWif);
      utxoContainer.innerHTML = '';
      // Clear all outputs and add a fresh default one with Wipe enabled
      const outputContainer = document.getElementById('outputContainer');
      outputContainer.innerHTML = '';
      addOutput();
      const defaultWipe = document.querySelector('#outputContainer [data-output] .output-wipe');
      if (defaultWipe) { defaultWipe.checked = true; handleWipeToggle(defaultWipe.closest('[data-output]')); }
      // Clear fetch address
      document.getElementById('fetchAddress').value = '';
      document.getElementById('fetchAddress').style.borderColor = '';
      document.getElementById('fetchStatus').textContent = '';
      // Clear PSBT state
      lastPsbt = null;
      dropFinalTransaction();
      clearIntent();
      clearHdOrigins();
      hidePsbtResult();
      setPsbtQrFormat('bbqr');
      document.getElementById('psbtHex').textContent = '';
      // Clear accumulator and list
      psbtAccumulator.length = 0;
      renderPsbtList();
      // Clear results
      document.getElementById('broadcastResult').innerText = '';
      // Reset fee rate and re-fetch defaults (auto-selects slow)
      document.getElementById('feeRate').value = '';
      document.querySelectorAll('.fee-preset').forEach(b => b.classList.remove('active'));
      document.getElementById('feeCalc').textContent = '';
      document.getElementById('feeRateSummary').textContent = '';
      fetchFeeRates();
      // Collapse fee rate section (keep expanded in test mode)
      if (!window.__TEST_MODE__) {
        document.getElementById('feeRateBody').style.display = 'none';
        document.getElementById('feeRateSummary').style.display = '';
        document.getElementById('feeRateChevron').style.transform = 'rotate(-90deg)';
      }
      // Reset tip to default (0.99% preset active, no sats yet)
      document.getElementById('tipSats').value = '';
      document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
      document.querySelector('.tip-preset[data-pct="0.99"]').classList.add('active');
      // Collapse tip section (keep expanded in test mode)
      if (!window.__TEST_MODE__) {
        document.getElementById('tipBody').style.display = 'none';
        document.getElementById('tipSummary').style.display = '';
        document.getElementById('tipChevron').style.transform = 'rotate(-90deg)';
      }
      updateTipAddress();
      updateTipSummary();
      // Software-signer override is a per-transaction claim; clear it (tests
      // keep it on, like the expanded sections, so legacy flows still build).
      document.getElementById('softwareSignerOverride').checked = !!window.__TEST_MODE__;
      // Reset lock time to the default (current block height)
      resetLocktime();
      if (!window.__TEST_MODE__) {
        document.getElementById('locktimeBody').style.display = 'none';
        document.getElementById('locktimeSummary').style.display = '';
        document.getElementById('locktimeChevron').style.transform = 'rotate(-90deg)';
      }
      // Reset layout and navigate to Create
      updateStepLayout();
      updateOutputPercentages();
      setStep(1);
      showCard('cardCreate');
    }


    function addInput(_, txid = '', vout = '', value = '', scriptPubKey = '') {
      endRemovalUndo();
      const div = document.createElement('div');
      div.setAttribute('data-utxo', '');
      div.style.marginBottom = '1rem';

      const eTx = escapeHtml(txid);
      const eVout = escapeHtml(vout);
      const eVal = escapeHtml(value);
      const eSpk = escapeHtml(scriptPubKey);
      div.innerHTML = `
        <!-- Row 1 : txid + delete -->
        <div class="row">
          <input class="grow" placeholder="txid" value="${eTx}">
          <button type="button" class="remove" aria-label="Remove this coin" title="Remove this coin">✕</button>
        </div>

        <!-- Row 2 : vout + value -->
        <div class="row" style="margin-top:0.4rem;">
          <input placeholder="vout"  value="${eVout}"  style="width:80px;">
          <input class="grow sats-box" placeholder="sats" value="${eVal}">
        </div>

        <!-- scriptPubKey + decoded label -->
        <div class="row" style="margin-top:0.4rem;">
          <input class="grow script-input" placeholder="scriptPubKey (hex)" value="${eSpk}">
        </div>
        <div class="script-label" style="font-size:0.85rem;color:var(--text-secondary);margin-top:0.2rem;">
          Address: <span>-</span>
        </div>

        <!-- Collapsible HW wallet signing info -->
        <span class="hw-toggle">Hardware wallet details ▸</span>
        <div class="hw-fields">
          <div class="row" style="margin-top:0.3rem;">
            <input class="hw-xfp" placeholder="Master fingerprint (8 hex, e.g. aabbccdd)" style="width:200px;">
            <input class="hw-path" placeholder="Derivation path (e.g. m/84'/0'/0'/0/5)" style="flex:1;">
          </div>
          <div class="row" style="margin-top:0.3rem;">
            <input class="grow hw-xpub" placeholder="Extended public key (xpub, ypub, zpub, vpub...)" style="font-family:'Courier New',monospace;font-size:0.82rem;">
          </div>
          <div class="row" style="margin-top:0.3rem;">
            <input class="grow hw-pubkey" placeholder="Public key (66 hex, compressed)">
          </div>
        </div>
        <!-- Collapsible WIF private key -->
        <span class="wif-toggle">Private key (WIF) ▸</span>
        <div class="wif-fields">
          <div class="row" style="margin-top:0.3rem;">
            <input class="grow wif-key" type="password" autocomplete="off" spellcheck="false"
                   placeholder="Private key (WIF), e.g. 5J..., K..., L..., c..."
                   style="font-family:'Courier New',monospace;font-size:0.82rem;">
            <button type="button" class="wif-clear btn-secondary" style="display:none;">Clear key</button>
          </div>
        </div>
      `;

      document.getElementById('utxoContainer').appendChild(div);

      // delete button handler
      div.querySelector('.remove').addEventListener('click', () => {
        endRemovalUndo();
        clearRowWif(div);
        div.remove();
        removeOrphanedSourceLabels();
        inputRowsChanged();
      });

      // Hardware wallet details toggle
      const toggle = div.querySelector('.hw-toggle');
      const hwFields = div.querySelector('.hw-fields');
      toggle.addEventListener('click', () => {
        const open = hwFields.classList.toggle('open');
        toggle.textContent = open ? 'Hardware wallet details ▾' : 'Hardware wallet details ▸';
      });

      // WIF: password field + Clear key; secret stays in WeakMap
      bindWifControls(div);

      // Auto-derive pubkey from xpub + path
      const xpubInput = div.querySelector('.hw-xpub');
      const pathInput = div.querySelector('.hw-path');
      const pubkeyInput = div.querySelector('.hw-pubkey');
      function tryDerivePubkey() {
        const xpub = xpubInput.value.trim();
        const path = pathInput.value.trim();
        pubkeyInput.readOnly = !!xpub;
        if (!xpub) { pubkeyInput.placeholder = 'Public key (66 hex, compressed)'; return; }
        if (!path) { pubkeyInput.value = ''; pubkeyInput.placeholder = 'Enter derivation path to derive key'; return; }
        try {
          pubkeyInput.value = derivePublicKeyFromXpub(xpub, path);
          colourField(pubkeyInput, true);
        } catch (e) {
          pubkeyInput.value = '';
          pubkeyInput.placeholder = e.message;
          colourField(pubkeyInput, false);
        }
      }
      if (xpubInput && pathInput) {
        xpubInput.addEventListener('input', tryDerivePubkey);
        pathInput.addEventListener('input', tryDerivePubkey);
      }

      // live script validation (unchanged)
      const scriptInput = div.querySelector('.script-input');
      const labelSpan   = div.querySelector('.script-label span');
      const updateLabel = () => {
        const net  = getSelectedNetwork();
        const addr = decodeAddressFromScript(scriptInput.value.trim(), net);
        labelSpan.textContent = addr ? addr : scriptInput.value.trim() ? 'Invalid scriptPubKey' : '';
        labelSpan.parentElement.style.display = labelSpan.textContent ? '' : 'none';
        colourField(scriptInput, !!addr);
        updateFeeCalc();        // fee recalculates when value box edited
      };
      scriptInput.addEventListener('input', updateLabel);
      updateLabel();

      // Auto-fetch raw tx when txid field loses focus
      const txidInput = div.querySelector('input');
      txidInput.addEventListener('blur', async () => {
        const { txid: tid } = rowCoin(div);
        if (tid.length === 64 && !rawTxCache.has(tid)) {
          try { await fetchRawTx(tid); } catch (e) { /* silent */ }
        }
      });
    }



    // After rows were removed or put back.
    function inputRowsChanged() {
      updateOutputPercentages();  // tip preset + wipe value follow the inputs
      updateStepLayout();
    }

    function removeOrphanedSourceLabels() {
      const container = document.getElementById('utxoContainer');
      container.querySelectorAll('.utxo-source-label').forEach(label => {
        // Collect UTXOs between this label and the next label (or end)
        const utxos = [];
        let el = label.nextElementSibling;
        while (el && !el.classList.contains('utxo-source-label')) {
          if (el.hasAttribute('data-utxo')) utxos.push(el);
          el = el.nextElementSibling;
        }
        if (utxos.length === 0) {
          label.remove();
        } else {
          // Update total and count in label
          const totalSats = utxos.reduce((s, u) => s + (+u.querySelectorAll('input')[2].value || 0), 0);
          const totalBtc = (totalSats / 1e8).toFixed(8).replace(/\.?0+$/, '');
          const span = label.querySelector('span');
          if (span) span.textContent = `${totalBtc} BTC (${plural(utxos.length, 'coin')})`;
        }
      });
    }

    function addFetchedInput(txid, vout, value, scriptPubKey, address, hwInfo = null, wif = null) {
      endRemovalUndo();
      const div = document.createElement('div');
      div.setAttribute('data-utxo', '');
      div.className = 'utxo-fetched';
      if (wif) setRowWif(div, wif);

      const shortTxid = txid.slice(0, 10) + '\u2026' + txid.slice(-6);
      const formattedSats = Number(value).toLocaleString();

      const mkHidden = (val, cls) => {
        const inp = document.createElement('input');
        inp.type = 'hidden';
        if (cls) inp.className = cls;
        inp.value = String(val);
        return inp;
      };
      div.appendChild(mkHidden(txid));
      div.appendChild(mkHidden(vout));
      div.appendChild(mkHidden(value));
      div.appendChild(mkHidden(scriptPubKey, 'script-input'));

      const row = document.createElement('div');
      row.className = 'utxo-fetched-row';
      const txSpan = document.createElement('span');
      txSpan.className = 'utxo-txid';
      txSpan.title = `${txid}:${vout}`;
      txSpan.appendChild(document.createTextNode(shortTxid));
      const bold = document.createElement('b');
      bold.textContent = `:${vout}`;
      txSpan.appendChild(bold);
      row.appendChild(txSpan);
      const sats = document.createElement('span');
      sats.className = 'utxo-sats';
      sats.textContent = `${formattedSats} sats`;
      row.appendChild(sats);
      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'remove';
      removeBtn.title = 'Remove this coin';
      removeBtn.setAttribute('aria-label', removeBtn.title);
      removeBtn.textContent = '\u2715';
      row.appendChild(removeBtn);
      div.appendChild(row);

      const addrEl = document.createElement('div');
      addrEl.className = 'utxo-fetched-addr';
      addrEl.title = String(address || '');
      setAddress(addrEl, address);
      div.appendChild(addrEl);

      if (hwInfo) {
        const hwToggle = document.createElement('span');
        hwToggle.className = 'hw-toggle';
        hwToggle.textContent = 'Hardware wallet details \u25b8';
        div.appendChild(hwToggle);
        const hwFields = document.createElement('div');
        hwFields.className = 'hw-fields';
        hwFields.innerHTML = `
          <div class="row" style="margin-top:0.3rem;">
            <input class="hw-xfp" placeholder="Master fingerprint (8 hex, e.g. aabbccdd)" style="width:200px;">
            <input class="hw-path" placeholder="Derivation path (e.g. m/84'/0'/0'/0/5)" style="flex:1;">
          </div>
          <div class="row" style="margin-top:0.3rem;">
            <input class="grow hw-xpub" placeholder="Extended public key (xpub, ypub, zpub, vpub...)" style="font-family:'Courier New',monospace;font-size:0.82rem;">
          </div>
          <div class="row" style="margin-top:0.3rem;">
            <input class="grow hw-pubkey" placeholder="Public key (66 hex, compressed)">
          </div>`;
        div.appendChild(hwFields);
      } else if (!wif) {
        const hint = document.createElement('div');
        hint.className = 'hw-hint';
        hint.style.cssText = 'font-size:0.78rem;color:var(--text-secondary);margin-top:0.3rem;';
        hint.appendChild(document.createTextNode('Hardware wallet? Find its coins with the wallet\'s '));
        const strong = document.createElement('strong');
        strong.textContent = 'zpub/xpub';
        hint.appendChild(strong);
        hint.appendChild(document.createTextNode(' instead of this address — that adds the key origin (fingerprint, path, public key) the device needs to sign. A plain address cannot be given one.'));
        div.appendChild(hint);
      }

      const wifToggle = document.createElement('span');
      wifToggle.className = 'wif-toggle';
      wifToggle.textContent = 'Private key (WIF) \u25b8';
      div.appendChild(wifToggle);
      const wifFieldsDiv = document.createElement('div');
      wifFieldsDiv.className = 'wif-fields';
      const wifRow = document.createElement('div');
      wifRow.className = 'row';
      wifRow.style.marginTop = '0.3rem';
      const wifInput = document.createElement('input');
      wifInput.className = 'grow wif-key';
      wifInput.type = 'password';
      wifInput.placeholder = 'Private key (WIF)';
      wifInput.autocomplete = 'off';
      wifInput.spellcheck = false;
      wifInput.style.cssText = "font-family:'Courier New',monospace;font-size:0.82rem;";
      wifRow.appendChild(wifInput);
      const clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.className = 'wif-clear btn-secondary';
      clearBtn.textContent = 'Clear key';
      clearBtn.style.display = 'none';
      wifRow.appendChild(clearBtn);
      wifFieldsDiv.appendChild(wifRow);
      div.appendChild(wifFieldsDiv);

      document.getElementById('utxoContainer').appendChild(div);

      div.querySelector('.remove').addEventListener('click', () => {
        endRemovalUndo();
        clearRowWif(div);
        div.remove();
        removeOrphanedSourceLabels();
        inputRowsChanged();
      });

      const toggle = div.querySelector('.hw-toggle');
      const hwFields = div.querySelector('.hw-fields');
      const xpubInput = div.querySelector('.hw-xpub');
      const pathInput = div.querySelector('.hw-path');
      const pubkeyInput = div.querySelector('.hw-pubkey');
      if (hwInfo && toggle) {
        xpubInput.value = hwInfo.xpub;
        pathInput.value = hwInfo.path;
        pubkeyInput.value = hwInfo.pubkey;
        pubkeyInput.readOnly = true;
        const xfpInput = div.querySelector('.hw-xfp');
        const xfp = hwInfo.xfp || hdFingerprints.get(hwInfo.xpub);
        if (xfpInput && xfp) xfpInput.value = xfp;
        setToggleLabel(toggle, true, 'Hardware wallet details \u25b8');
        toggle.addEventListener('click', () => {
          const open = hwFields.classList.toggle('open');
          setToggleLabel(toggle, true, open ? 'Hardware wallet details \u25be' : 'Hardware wallet details \u25b8');
        });
      }

      bindWifControls(div);

      function tryDerivePubkey() {
        if (!xpubInput || !pathInput || !pubkeyInput) return;
        const xpub = xpubInput.value.trim();
        const path = pathInput.value.trim();
        pubkeyInput.readOnly = !!xpub;
        if (!xpub) { pubkeyInput.placeholder = 'Public key (66 hex, compressed)'; return; }
        if (!path) { pubkeyInput.value = ''; pubkeyInput.placeholder = 'Enter derivation path to derive key'; return; }
        try {
          const pub = derivePublicKeyFromXpub(xpub, path);
          if (!pubkeyCorrespondsToAddress(pub, address, getSelectedNetwork())) {
            throw new Error('This path leads to a different address');
          }
          pubkeyInput.value = pub;
          colourField(pubkeyInput, true);
        } catch (e) {
          pubkeyInput.value = '';
          pubkeyInput.placeholder = e.message;
          colourField(pubkeyInput, false);
        }
      }
      if (xpubInput && pathInput) {
        xpubInput.addEventListener('input', tryDerivePubkey);
        pathInput.addEventListener('input', tryDerivePubkey);
      }
      updateStepLayout();
    }


    function addOutput(_, address = '', value = '') {
      const div = document.createElement('div');
      div.setAttribute('data-output', '');
      div.style.marginBottom = '1rem';

      const row = document.createElement('div');
      row.className = 'row';
      const addrInput = document.createElement('input');
      addrInput.className = 'output-address';
      addrInput.placeholder = 'address';
      addrInput.value = address || '';
      // The box and, when it cuts the address, the whole address right under it.
      const addrCol = document.createElement('div');
      addrCol.className = 'address-col';
      const fullAddress = document.createElement('div');
      fullAddress.className = 'full-address';
      fullAddress.setAttribute('aria-hidden', 'true');  // the box already reads it
      fullAddress.style.display = 'none';
      addrCol.append(addrInput, fullAddress);
      row.appendChild(addrCol);
      const valWrap = document.createElement('div');
      valWrap.style.cssText = 'display:flex;flex-direction:column';
      const valInput = document.createElement('input');
      valInput.className = 'output-value';
      valInput.placeholder = 'sats';
      valInput.type = 'number';
      valInput.style.width = '110px';
      valInput.value = value === '' || value === undefined || value === null ? '' : String(value);
      valWrap.appendChild(valInput);
      const pct = document.createElement('small');
      pct.className = 'output-pct';
      pct.style.cssText = 'text-align:right;color:var(--text-secondary);font-size:0.75rem';
      valWrap.appendChild(pct);
      row.appendChild(valWrap);
      const wipeBox = document.createElement('label');
      wipeBox.className = 'wipe-label';
      const wipeChk = document.createElement('input');
      wipeChk.type = 'checkbox';
      wipeChk.className = 'output-wipe';
      const wipeText = document.createElement('span');
      wipeText.className = 'wipe-text';  // filled by updateWipeLabels()
      wipeBox.append(wipeChk, wipeText);
      row.appendChild(wipeBox);
      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'remove';
      removeBtn.title = 'Remove this address';
      removeBtn.setAttribute('aria-label', removeBtn.title);
      removeBtn.textContent = '\u2715';
      row.appendChild(removeBtn);
      div.appendChild(row);

      document.getElementById('outputContainer').appendChild(div);
      bindAddressEcho(addrInput, fullAddress);

      addrInput.addEventListener('input', () => {
        const net     = getSelectedNetwork();
        const isValid = validateBitcoinAddress(addrInput.value.trim(), net);
        colourField(addrInput, isValid);
      });

      valInput.addEventListener('input', () => { updateOutputPercentages(); });
      wipeChk.addEventListener('change', () => { handleWipeToggle(div); });
      removeBtn.addEventListener('click', () => { div.remove(); updateWipeLabels(); updateOutputPercentages(); });

      updateWipeLabels();
      updateOutputPercentages();
    }

    // ── output percentage / wipe helpers ─────────────────────────

    function getTipOutputCount() {
      return (parseInt(document.getElementById('tipSats').value) || 0) > 0 ? 1 : 0;
    }

    function getAvailableSats() {
      const totalIn = Array.from(document.querySelectorAll('[data-utxo]'))
        .reduce((s, r) => s + (+r.querySelectorAll('input')[2].value || 0), 0);
      const feeRateSat = parseFloat(document.getElementById('feeRate').value) || 0;
      if (!feeRateSat || totalIn === 0) return totalIn;
      const estFee = Math.ceil(feeRateSat * estimateVsize());
      return Math.max(0, totalIn - estFee);
    }

    // Resolves an address no import listed (typically the next change address)
    // against EVERY xpub imported this session -- never guesses a path for an
    // unrelated address. The result carries no fingerprint of its own;
    // knownOriginFor() adds the wallet's, or rejects the origin without one.
    function resolveHdOriginForAddress(address) {
      if (!address) return null;
      for (const w of hdWallets.values()) {
        if (!hdFingerprints.has(w.xpub)) continue;  // unusable anyway; skip deriving
        if (!w.derived) {
          w.derived = new Map();
          for (const chain of [0, 1]) {
            for (let i = 0; i < w.search; i++) {
              try {
                const d = hdDeriveFrom(w, w.type, chain, i);
                w.derived.set(d.address, d);
              } catch { /* invalid child: skip this index */ }
            }
          }
        }
        const d = w.derived.get(address);
        if (d) {
          return {
            xfp: '',
            derivationPath: hdFullPathFor(w, d.chain, d.index),
            pubkey: Buffer.from(d.pubkey).toString('hex'),
            xpub: w.xpub,
          };
        }
      }
      return null;
    }

    // Create refuses a row whose txid or output index is not exactly that. bitcoinjs
    // ignores junk after 64 hex characters, so such a row would be signed but never
    // compared with its previous transaction; parseInt() reads 1e5 as output 1. The
    // message does not repeat the text: it could be a key pasted in the wrong field.
    function inputRowsProblem() {
      const rows = document.querySelectorAll('#utxoContainer [data-utxo]');
      for (const [i, row] of rows.entries()) {
        const { txid, vout } = rowCoin(row);
        if (!/^[0-9a-f]{64}$/.test(txid)) {
          return `Input #${i + 1}: the txid must be exactly 64 characters, 0-9 and a-f, with nothing after it.`;
        }
        if (!Number.isInteger(vout)) {
          return `Input #${i + 1}: the output index (vout) must be a whole number from 0 to 4294967295, digits only.`;
        }
      }
      return null;
    }

    // The input rows as createPsbtFromInputs wants them.
    function gatherInputs() {
      return Array.from(document.querySelectorAll('#utxoContainer [data-utxo]')).map(row => {
        const inputs = row.querySelectorAll('input');
        const [, , valueInput, scriptInput] = inputs;
        const xfpInput = row.querySelector('.hw-xfp');
        const pathInput = row.querySelector('.hw-path');
        const pubkeyInput = row.querySelector('.hw-pubkey');
        return {
          ...rowCoin(row),
          value: parseInt(valueInput.value),
          scriptPubKey: scriptInput.value.trim(),
          xfp: xfpInput ? xfpInput.value.trim() : '',
          derivationPath: pathInput ? pathInput.value.trim().replace(/[hH]/g, "'") : '',
          pubkey: pubkeyInput ? pubkeyInput.value.trim() : '',
          // Needed so taproot inputs can resolve their internal key even when
          // no explicit pubkey field was filled in (the WIF-sweep case).
          wif: getRowWif(row),
        };
      });
    }

    function gatherOutputs() {
      // Genuine derivations from the input rows' HW fields, read fresh each
      // time so an edited or cleared field takes effect. Other addresses go
      // through the HD import registry. Never invent metadata for an address
      // we cannot prove.
      const fromRows = new Map();
      document.querySelectorAll('#utxoContainer [data-utxo]').forEach(row => {
        const xfp = row.querySelector('.hw-xfp');
        const path = row.querySelector('.hw-path');
        const pub = row.querySelector('.hw-pubkey');
        const xpub = row.querySelector('.hw-xpub');
        const addrEl = row.querySelector('.utxo-fetched-addr');
        let addr = addrEl ? addrEl.textContent.trim() : '';
        if (!addr) {
          // Manual rows: decode from scriptPubKey when possible.
          const spk = row.querySelector('.script-input');
          if (spk && spk.value.trim()) {
            try { addr = decodeAddressFromScript(spk.value.trim(), getSelectedNetwork()) || ''; } catch { addr = ''; }
          }
        }
        if (addr && xfp && path && pub && isValidFingerprint(xfp.value.trim()) && path.value.trim() && pub.value.trim()) {
          fromRows.set(addr, {
            xfp: xfp.value.trim(),
            derivationPath: path.value.trim().replace(/[hH]/g, "'"),
            pubkey: pub.value.trim(),
            xpub: xpub ? xpub.value.trim() : '',
          });
        }
      });

      const outputs = Array.from(document.querySelectorAll('#outputContainer [data-output]')).map(r => {
        const addr = r.querySelector('.output-address').value.trim();
        const val  = parseInt(r.querySelector('.output-value').value) || 0;
        const o = { address: addr, value: val };
        const k = fromRows.get(addr) || knownOriginFor(addr);
        if (k) Object.assign(o, k);
        return o;
      }).filter(o => o.address && o.value > 0);
      // Include tip output if > 0 (no derivation — tip address is not ours)
      const tipSats = parseInt(document.getElementById('tipSats').value) || 0;
      const tipAddr = document.getElementById('tipAddress').value.trim();
      if (tipSats > 0 && tipAddr) {
        outputs.push({ address: tipAddr, value: tipSats });
      }
      return outputs;
    }

    // [script, standard dust limit in sats, size of an input spending it in vB]
    const SCRIPT_SIZES = [
      [/^76a914.{40}88ac$/i, 546, 148],  // P2PKH
      [/^a914.{40}87$/i,     540, 91],   // P2SH, spent as P2SH-P2WPKH
      [/^0014.{40}$/i,       294, 68],   // P2WPKH
      [/^5120.{64}$/i,       330, 58],   // P2TR
    ];
    // Anything else, P2WSH included, is sized as a P2PKH input. scriptSizes()
    // computes the dust limit of a witness script. No address decodes to any
    // other kind of script, so its 546 is only a fallback: the highest limit in
    // the table, because refusing too much is safer than building a transaction
    // that nodes drop.
    const OTHER_SCRIPT = [null, 546, 148];
    const TIP_DUST_LIMIT = 294;             // every tip address is P2WPKH

    function scriptSizes(scriptHex) {
      const known = SCRIPT_SIZES.find(([re]) => re.test(scriptHex));
      const [, dustLimit, inputVsize] = known || OTHER_SCRIPT;
      // Bitcoin Core's rule for a witness script the table lacks.
      if (!known && isWitnessScript(scriptHex)) return { dustLimit: 3 * (scriptHex.length / 2 + 76), inputVsize };
      return { dustLimit, inputVsize, known: !!known };
    }

    // 8 bytes of amount, 1 of script length, then the script. 31 (P2WPKH) while
    // the address is empty or invalid.
    function outputVsize(address) {
      if (!address) return 31;
      // Decoding is slow, and every added row sizes all the others again.
      const key = `${document.getElementById('network').value}|${address}`;
      if (!outputVsizes.has(key)) {
        // Only valid addresses are kept: anything else could be a mispasted key.
        try {
          outputVsizes.set(key, 9 + bitcoin.address.toOutputScript(address, getSelectedNetwork()).length);
        } catch { return 31; }
      }
      return outputVsizes.get(key);
    }

    // The coins on the page, for sizing and for choosing the smallest. `usable`: value,
    // txid, output index and script are all there and valid.
    function coinsOnPage() {
      return Array.from(document.querySelectorAll('#utxoContainer [data-utxo]')).map(row => {
        const [txid, vout, value, script] = Array.from(row.querySelectorAll('input'), input => input.value.trim());
        return {
          row, script, value: +value || 0, longKey: getRowWif(row).length === 51,
          usable: /^[0-9a-f]{64}$/i.test(txid) && /^\d+$/.test(vout) && +vout <= 0xffffffff &&
            /^\d+$/.test(value) && +value <= 21e14 && (isWitnessScript(script) || scriptSizes(script).known),
        };
      });
    }

    // Size in vB of each of these coins as an input, by script type, with the
    // longest signature.
    function coinVsizes(coins = coinsOnPage()) {
      const isLegacy = script => /^76a914/i.test(script);
      const mixed = !coins.every(({ script }) => isLegacy(script));
      return coins.map(({ script, longKey }) => {
        if (!script) return 68;
        const { inputVsize } = scriptSizes(script);
        if (!isLegacy(script)) return inputVsize;
        // Next to a SegWit input, a P2PKH input carries an empty witness: 1/4 vB.
        // An uncompressed key (its WIF has 51 characters, not 52) is 32 bytes longer.
        return inputVsize + (mixed ? 0.25 : 0) + (longKey ? 32 : 0);
      });
    }

    // Size in vB of the transaction the form describes. The page's fee, Wipe and
    // Create's questions all use this one number.
    function estimateVsize(coins = coinVsizes(), tips = getTipOutputCount()) {
      const addresses = Array.from(document.querySelectorAll('#outputContainer [data-output] .output-address'))
        .map(input => input.value.trim());
      const nOut = Math.max(1, addresses.length) + tips;
      let vsize = 10.5 + 31 * (nOut - addresses.length);  // the tip is P2WPKH
      // Above 252, a count of inputs or outputs takes 3 bytes instead of 1.
      vsize += (coins.length > 252 ? 2 : 0) + (nOut > 252 ? 2 : 0);
      for (const size of coins) vsize += size;
      for (const address of addresses) vsize += outputVsize(address);
      return Math.ceil(vsize);
    }

    // Nodes do not relay a larger transaction (400,000 weight units), so Create
    // refuses it before it looks anything up, builds or signs.
    const MAX_RELAY_VSIZE = 100000;
    function overRelaySize() {
      const coins = coinVsizes();
      const vsize = estimateVsize(coins);
      if (vsize <= MAX_RELAY_VSIZE) return null;
      // Smallest coins first: then removing this many is enough whichever they are.
      const smallest = [...coins].sort((a, b) => a - b);
      let remove = 0;
      for (let excess = vsize - MAX_RELAY_VSIZE; excess > 0 && remove < smallest.length; remove++) excess -= smallest[remove];
      return { coins, vsize, remove, outputsAlone: remove >= smallest.length };
    }

    // Which coins to remove so that the rest can be sent: the smallest amounts first,
    // of equal amounts the one that takes more room, then the upper one, and as few of
    // them as that order allows. Incomplete rows are left alone and only counted.
    // { rows: null } when that is not enough, or would leave no complete coin.
    function smallestCoinsToRemove() {
      const coins = coinsOnPage();
      const sizes = coinVsizes(coins);
      const order = [...coins.keys()].filter(i => coins[i].usable)
        .sort((a, b) => coins[a].value - coins[b].value || sizes[b] - sizes[a] || a - b);
      const presetTip = document.querySelector('.tip-preset.active');
      // The one size estimate, for the page without the first `count` of them. Fewer
      // coins can also mean a smaller percentage tip, below dust and so left out.
      const fits = count => {
        const gone = new Set(order.slice(0, count));
        const left = coins.filter((_, i) => !gone.has(i));
        const tips = presetTip ? (presetTipSats(presetTip, left.reduce((s, c) => s + c.value, 0)) ? 1 : 0) : undefined;
        return estimateVsize(coinVsizes(left), tips) <= MAX_RELAY_VSIZE;
      };
      const incomplete = coins.length - order.length;
      let low = 1, high = order.length - 1;
      if (high < 1 || !fits(high)) return { rows: null, incomplete };
      // Removing one more never makes the transaction larger.
      while (low < high) {
        const middle = (low + high) >> 1;
        if (fits(middle)) high = middle; else low = middle + 1;
      }
      const chosen = order.slice(0, low).map(i => coins[i]);
      return { rows: chosen.map(c => c.row), sats: chosen.reduce((s, c) => s + c.value, 0), incomplete };
    }

    function removeLabel(count) {
      return count === 1 ? 'Remove the smallest coin' : `Remove the ${count.toLocaleString('en-US')} smallest coins`;
    }

    // It and Undo keep their places while Create or Combine runs, so that nothing moves
    // under the pointer.
    function updateRemoveButton() {
      const button = document.getElementById('removeSmallest');
      button.style.display = removeOffer ? '' : 'none';
      button.style.visibility = workRunning() ? 'hidden' : '';
      if (removeOffer) button.textContent = removeLabel(removeOffer);
      const undo = document.getElementById('undoRemove');
      undo.style.display = removal ? '' : 'none';
      undo.style.visibility = button.style.visibility;
    }
    function workRunning() {
      return [creating, combining].some(work => work && work.session === pageSession);
    }

    // What the user is looking at must not move away from under the pointer when something
    // above it goes or comes back. Not every browser takes care of that itself.
    function withInPlace(id, change) {
      const top = () => document.getElementById(id).getBoundingClientRect().top;
      const before = top();
      change();
      window.scrollBy({ top: top() - before, behavior: 'instant' });
      removalSwappedAt = performance.now();
    }
    // Remove and Undo take each other's place: the second click of a double-click is
    // not meant for the new one. A click made while the page was busy comes late, so
    // what counts is when it was made.
    function meantForTheOther(event) {
      return event.timeStamp > 0 && event.timeStamp < removalSwappedAt + 500;
    }

    function removeSmallestCoins() {
      if (workRunning() || asking) return;
      const { rows, sats } = smallestCoinsToRemove();
      // Never another number than the button said.
      if (!rows || rows.length !== removeOffer) return updateFeeCalc();
      const body = document.getElementById('feeRateBody');
      // Down to the button's lower edge: Tip does not rise to where it was pressed.
      const height = document.getElementById('removeSmallest').getBoundingClientRect().bottom - body.getBoundingClientRect().top;
      withInPlace('feeRateGroup', () => {
        const note = document.getElementById('removedNote');
        const more = note.textContent ? 'more ' : '';
        endRemovalUndo();
        const before = [...document.getElementById('utxoContainer').children];
        const totals = before.filter(el => el.matches('.utxo-source-label'))
          .map(label => label.querySelector('span')).map(span => [span, span.textContent]);
        removal = { rows, before, totals };  // first: from here on it answers for their keys
        rows.forEach(row => row.remove());
        removeOrphanedSourceLabels();
        const one = rows.length === 1;
        note.textContent =
          `Removed ${rows.length.toLocaleString('en-US')} ${more}coin${one ? '' : 's'} worth ${sats.toLocaleString('en-US')} sats. ` +
          `To sweep ${one ? 'it too, add it' : 'them too, add them'} again for a second transaction.`;
        body.style.minHeight = `${height}px`;
        inputRowsChanged();
        document.getElementById('undoRemove').focus({ preventScroll: true });
      });
    }

    // Puts back the very same elements: their fields, open or closed parts and keys
    // never left them. Any other change of the rows has ended the offer before.
    function undoRemoval() {
      if (!removal || workRunning() || asking) return;
      const { before, totals } = removal;
      removal = null;  // the keys belong to rows on the page again
      withInPlace('feeRateGroup', () => {
        const container = document.getElementById('utxoContainer');
        for (let i = before.length - 1; i >= 0; i--) {
          if (!before[i].isConnected) container.insertBefore(before[i], before[i + 1] || null);
        }
        totals.forEach(([span, text]) => { span.textContent = text; });
        endRemovalUndo();
        inputRowsChanged();
        document.getElementById('removeSmallest').focus({ preventScroll: true });
      });
    }

    // Ends the Undo offer and drops the keys of the removed coins. Every change of the
    // input rows calls it, and so do a fetch, a Create that builds something, Combine, a
    // confirmed broadcast, Reset and a network change. Outputs, tip and fee rate do not:
    // Undo works them out again. keepNote: no row came or went, so the note stays.
    function endRemovalUndo(keepNote = false) {
      const note = document.getElementById('removedNote');
      const offered = !!removal;
      const rows = removal ? removal.rows : [];
      removal = null;
      rows.forEach(clearRowWif);  // all keys before anything that touches a field
      for (const row of rows) {
        const field = row.querySelector('.wif-key');
        if (field) field.value = '';  // text that was not accepted as a key
      }
      if (keepNote && !offered) return;
      const change = () => {
        note.textContent = keepNote ? `${note.textContent} Undo is no longer available.` : '';
        document.getElementById('undoRemove').style.display = 'none';
        document.getElementById('feeRateBody').style.minHeight = '';
      };
      // Whoever pressed Create or is still at the fee section keeps Tip and all below it in
      // place. Anyone else is in the rows above, which do not move by themselves.
      if (keepNote && (workRunning() || document.getElementById('feeRateGroup').contains(document.activeElement))) withInPlace('tipGroup', change);
      else change();
    }

    function tooLargeProblem() {
      const over = overRelaySize();
      if (!over) return null;
      const { coins, vsize, remove, outputsAlone } = over;
      const n = x => x.toLocaleString('en-US');
      const size = `The transaction would be about ${n(vsize)} vB. Nodes do not relay more than ${n(MAX_RELAY_VSIZE)} vB.`;
      if (outputsAlone) return `Pay some of the outputs in a second transaction. The outputs alone are too many.\n\n${size}`;
      if (removeOffer) return `Too large for one transaction. Open "Network fee" and use "${removeLabel(removeOffer)}", or remove coins yourself, and sweep those in a second transaction.\n\n${size}`;
      return `Remove about ${n(remove)} of the ${n(coins.length)} coins, and sweep those in a second transaction.\n\n${size}`;
    }

    // 0 for an invalid address: createPsbtFromInputs() reports that one.
    function dustLimitFor(address) {
      try {
        const script = bitcoin.address.toOutputScript(address, getSelectedNetwork());
        return scriptSizes(Buffer.from(script).toString('hex')).dustLimit;
      } catch { return 0; }
    }

    // parseInt() reads 1e5 as 1 and 1.5 as 1, so only plain digits are safe. A
    // number field holding text it cannot parse reports '' and sets badInput.
    function isBadAmount(input) {
      const v = input.value.trim();
      return input.validity.badInput || (v !== '' && !/^\d+$/.test(v));
    }

    // gatherOutputs() skips a row that lacks an address or an amount, and the
    // skipped money would go to the miner, or leave the tip as the only output.
    // So Create refuses such a row. A completely empty row is harmless.
    // It also refuses amounts that would be misread, and outputs so small that
    // nodes would not relay the transaction.
    function outputRowsProblem() {
      const tipInput = document.getElementById('tipSats');
      const amounts = Array.from(document.querySelectorAll('#outputContainer [data-output] .output-value'));
      const bad = amounts.findIndex(isBadAmount);
      if (bad >= 0 || isBadAmount(tipInput)) {
        return `${bad >= 0 ? `Output #${bad + 1}` : 'Tip'}: the amount must be a whole number of sats, digits only.`;
      }
      const rows = Array.from(document.querySelectorAll('#outputContainer [data-output]')).map((r, i) => ({
        n: i + 1,
        address: r.querySelector('.output-address').value.trim(),
        value: parseInt(r.querySelector('.output-value').value) || 0,
        wipe: r.querySelector('.output-wipe').checked,
      }));
      const noAddress = rows.find(r => !r.address && r.value > 0);
      if (noAddress) return `Output #${noAddress.n} has ${noAddress.value.toLocaleString('en-US')} sats but no address. Enter the destination address.`;
      const noValue = rows.find(r => r.address && r.value <= 0);
      if (noValue) {
        return `Output #${noValue.n} has an address but would receive nothing. ` +
          // The amount of the Wipe output is calculated, and its field disabled.
          (noValue.wipe ? 'Lower the tip or network fee, or add more coins.'
            : 'Enter an amount, lower the tip or network fee, or remove the output.');
      }
      if (!rows.some(r => r.address)) return 'Enter the address to send to first.';
      for (const r of rows.filter(r => r.address)) {
        const limit = dustLimitFor(r.address);
        if (r.value < limit) {
          return `Output #${r.n} would receive ${r.value.toLocaleString('en-US')} sats, below the ${limit.toLocaleString('en-US')} sat minimum for its address type. ` +
            'Nodes would not relay the transaction. ' +
            (r.wipe ? 'Lower the tip or network fee, or add more coins.' : 'Raise the amount or remove the output.');
        }
      }
      const tipSats = parseInt(tipInput.value) || 0;
      if (tipSats > 0 && tipSats < TIP_DUST_LIMIT) {
        return `Tip: ${tipSats} sats is below the ${TIP_DUST_LIMIT} sat minimum. ` +
          'Nodes would not relay the transaction. Raise the tip or choose No Tip.';
      }
      return null;
    }

    // A likely typo. Only mainnet has a fee market to compare with; above 1000
    // is unusual anywhere. A preset is no exception: one is applied at load without
    // a click, and a backend's answer can be wrong. One that is wrong in every tier
    // agrees with itself, so mainnet asks above 200 whatever the fastest rate is.
    function isUnusualFeeRate(feeRate) {
      if (feeRate > 1000) return true;
      if (document.getElementById('network').value !== 'mainnet') return false;
      const fastest = fastestFeeRate();
      if (!fastest) return feeRate > 100;
      return feeRate > Math.min(200, Math.max(10, 3 * fastest));
    }

    // For Create, and for Combine of a file that was not built here.
    const isLargeFee = (totalIn, fee) => fee * 4 > totalIn;
    const percentOf = (totalIn, sats) => (sats / totalIn * 100).toFixed(2);
    function minerFee(totalIn, fee) {
      return `The miner fee would be ${fee.toLocaleString('en-US')} sats (${percentOf(totalIn, fee)}% of the inputs)`;
    }

    // Amounts that are valid but look like a mistake. Returns the questions to
    // ask before Create; `fee` is what the transaction would really pay.
    function costlyAmountQuestions(totalIn, fee) {
      const questions = [];
      const n = sats => sats.toLocaleString('en-US');
      const feeRate = parseFloat(document.getElementById('feeRate').value);
      if (isUnusualFeeRate(feeRate)) {
        const fastest = fastestFeeRate();
        questions.push(`The fee rate is ${feeRate} sat/vB, which is unusually high. ` +
          (fastest ? `The fastest current rate is ${fastest} sat/vB. ` : '') +
          `${minerFee(totalIn, fee)}.`);
      }
      const estimate = Math.ceil(feeRate * estimateVsize());
      // Whatever the outputs do not claim goes to the miner.
      if (fee - estimate > Math.max(1000, Math.min(estimate / 2, 10000))) {
        questions.push(`${minerFee(totalIn, fee)}, ` +
          `but your fee rate needs about ${n(estimate)}.\n\n` +
          `Anything not assigned to an address goes to the miner. To keep it, tick "${wipeLabel()}" next to one of your addresses under "Send to".`);
      }
      // Small coins can lose a large share to a rate that is not unusual.
      if (questions.length === 0 && isLargeFee(totalIn, fee)) {
        questions.push(minerFee(totalIn, fee) + (fee > estimate
          ? `, but your fee rate of ${feeRate} sat/vB needs about ${n(estimate)}. Ticking "${wipeLabel()}" under "Send to" keeps the rest.`
          : ` at a fee rate of ${feeRate} sat/vB.`));
      }
      const tipSats = parseInt(document.getElementById('tipSats').value) || 0;
      if (tipSats * 20 > totalIn) {
        questions.push(`The tip is ${n(tipSats)} sats, ${percentOf(totalIn, tipSats)}% of the inputs.`);
      }
      return questions;
    }

    // 0 below the dust limit: such a tip would keep the whole transaction from relaying.
    function presetTipSats(button, totalIn) {
      const tipSats = Math.floor(totalIn * parseFloat(button.dataset.pct) / 100);
      return tipSats >= TIP_DUST_LIMIT ? tipSats : 0;
    }

    function recalcTipIfPreset() {
      const activeBtn = document.querySelector('.tip-preset.active');
      if (!activeBtn) return;
      const totalIn = Array.from(document.querySelectorAll('[data-utxo]'))
        .reduce((s, r) => s + (+r.querySelectorAll('input')[2].value || 0), 0);
      document.getElementById('tipSats').value = presetTipSats(activeBtn, totalIn) || '';
      updateTipSummary();
    }

    function updateOutputPercentages() {
      recalcTipIfPreset();
      recalcWipeOutput();
      const totalIn = Array.from(document.querySelectorAll('[data-utxo]'))
        .reduce((s, r) => s + (+r.querySelectorAll('input')[2].value || 0), 0);
      document.querySelectorAll('#outputContainer [data-output]').forEach(row => {
        const pctLabel = row.querySelector('.output-pct');
        const sats = parseInt(row.querySelector('.output-value').value) || 0;
        pctLabel.textContent = (totalIn > 0 && sats > 0) ? (sats / totalIn * 100).toFixed(2) + '%' : '';
      });
      updateFeeCalc();
    }

    function handleWipeToggle(row) {
      const wipeChk  = row.querySelector('.output-wipe');
      const valInput = row.querySelector('.output-value');
      if (wipeChk.checked) {
        // Enforce single wipe
        document.querySelectorAll('#outputContainer [data-output]').forEach(r => {
          if (r !== row) {
            const w = r.querySelector('.output-wipe');
            if (w.checked) {
              w.checked = false;
              r.querySelector('.output-value').placeholder = 'sats';
              r.querySelector('.output-value').disabled = false;
            }
          }
        });
        valInput.value = '';
        updateWipeLabels();  // its placeholder
        valInput.disabled = true;
      } else {
        valInput.placeholder = 'sats';
        valInput.disabled = false;
      }
      updateOutputPercentages();
    }

    function recalcWipeOutput() {
      const wipeChk = document.querySelector('#outputContainer [data-output] .output-wipe:checked');
      if (!wipeChk) return;
      const row = wipeChk.closest('[data-output]');
      const available = getAvailableSats();
      let otherSum = 0;
      document.querySelectorAll('#outputContainer [data-output]').forEach(r => {
        if (r === row) return;
        otherSum += parseInt(r.querySelector('.output-value').value) || 0;
      });
      const tipSats = parseInt(document.getElementById('tipSats').value) || 0;
      const wipeValue = Math.max(0, available - otherSum - tipSats);
      row.querySelector('.output-value').value = wipeValue;
    }

    function colourField(el, isValid) {
      const empty = el.value.trim() === '';
      el.style.borderColor = empty ? 'rgba(255,255,255,0.15)'
                                  : (isValid ? '#2ecc71' : '#e74c3c');
    }


    // returns address string, or null if script is unknown / wrong network
    function decodeAddressFromScript(hex, network) {
      try {
        // 1. try the built‑in decoder for non‑Taproot scripts
        const script = hexToBytes(hex);
        return bitcoin.address.fromOutputScript(script, network);
      } catch (e) {
        /* fall through */}
      
      // 2. manual Taproot detection  (OP_1 0x20 <32‑byte‑pubkey>)
      try {
        const bytes = hexToBytes(hex);
        if (bytes.length === 34 && bytes[0] === 0x51 && bytes[1] === 0x20) {
          const pubkey = bytes.slice(2);          // 32‑byte x‑only key
          return bitcoin.address.toBech32(pubkey, 1, network.bech32);  // bech32m
        }
      } catch (e) { /* ignore */ }

      return null;   // unknown or wrong‑network script
    }


    // re‑validate all scriptPubKey fields when the user changes network
    function refreshAllScriptLabels() {
      document.querySelectorAll('.script-input').forEach(input =>
        input.dispatchEvent(new Event('input'))
      );
    }

    function estimateVirtualSize(psbt) {
      // Rough vsize estimate: base size + witness overhead.
      // This assumes SegWit P2WPKH inputs and standard outputs.
      const inputCount = psbt.data.inputs.length;
      const outputCount = psbt.data.outputs.length;

      const baseSize = 10 + inputCount * 41 + outputCount * 34;
      const witnessSize = inputCount * 107; // Approx for P2WPKH
      const totalSize = baseSize + witnessSize;

      return Math.ceil((3 * baseSize + witnessSize) / 4); // vsize formula
    }


    function hexToBytes(hex) {
      if (!hex || typeof hex !== 'string') return new Uint8Array();
      if (hex.length % 2 !== 0) throw new Error('Invalid hex string');
      // parseInt() returns NaN for non-hex, which a Uint8Array silently
      // coerces to 0 -- a corrupted script that fails only at broadcast.
      if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('Invalid hex string');
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
      }
      return bytes;
    }

    // 33-byte compressed pubkey -> 32-byte x-only (BIP340)
    function toXOnly(pubkey) {
      const b = Buffer.from(pubkey);
      return b.length === 32 ? b : b.slice(1);
    }

    function isTaprootScript(scriptPubKeyHex) {
      return (scriptPubKeyHex || '').toLowerCase().startsWith('5120');
    }

    // True when tweaking this keypair's internal key yields the P2TR scriptPubKey.
    function wifMatchesTaprootScript(kp, scriptPubKeyHex) {
      if (!isTaprootScript(scriptPubKeyHex)) return false;
      try {
        const internal = toXOnly(Buffer.from(kp.publicKey));
        const p2tr = bitcoin.payments.p2tr({ internalPubkey: internal, network: getSelectedNetwork() });
        const expected = Buffer.from(p2tr.output).toString('hex').toLowerCase();
        return expected === String(scriptPubKeyHex).toLowerCase();
      } catch {
        return false;
      }
    }

    // Confirm a claimed pubkey actually produces the output address before
    // attaching bip32Derivation / tapInternalKey (issue #2).
    function pubkeyCorrespondsToAddress(pubkeyHex, address, network) {
      if (!pubkeyHex || !address) return false;
      try {
        return pubkeyMatchesScript(pubkeyHex,
          Buffer.from(bitcoin.address.toOutputScript(address, network)).toString('hex'), network);
      } catch {
        return false;
      }
    }

    // P2WPKH, P2TR, P2SH (only P2SH-P2WPKH is supported here) and P2PKH.
    function isSingleKeyScript(scriptPubKeyHex) {
      return /^(0014[0-9a-f]{40}|5120[0-9a-f]{64}|a914[0-9a-f]{40}87|76a914[0-9a-f]{40}88ac)$/i.test(scriptPubKeyHex || '');
    }

    // False for any script isSingleKeyScript() does not cover.
    function pubkeyMatchesScript(pubkeyHex, scriptPubKeyHex, network) {
      try {
        const spk = scriptPubKeyHex.toLowerCase();
        const pub = Buffer.from(pubkeyHex.trim(), 'hex');
        if (isTaprootScript(spk)) {
          const internal = toXOnly(pub);
          const p2tr = bitcoin.payments.p2tr({ internalPubkey: internal, network });
          return Buffer.from(p2tr.output).toString('hex').toLowerCase() === spk;
        }
        if (spk.startsWith('0014') && spk.length === 44) {
          const p2wpkh = bitcoin.payments.p2wpkh({ pubkey: pub, network });
          return Buffer.from(p2wpkh.output).toString('hex').toLowerCase() === spk;
        }
        if (spk.startsWith('a914') && spk.length === 46) {
          const p2sh = bitcoin.payments.p2sh({
            redeem: bitcoin.payments.p2wpkh({ pubkey: pub, network }),
            network,
          });
          return Buffer.from(p2sh.output).toString('hex').toLowerCase() === spk;
        }
        if (spk.startsWith('76a914') && spk.endsWith('88ac')) {
          const p2pkh = bitcoin.payments.p2pkh({ pubkey: pub, network });
          return Buffer.from(p2pkh.output).toString('hex').toLowerCase() === spk;
        }
        return false;
      } catch {
        return false;
      }
    }

    // A path from the master key ("m/84'/0'/0'/0/5"). bip174 drops everything
    // before the first "/", so a relative path ("0/5") would be written as a
    // different, wrong path: no key origin is ever written without this check.
    // Every number must fit in 31 bits: bip174 wraps a larger one silently, to
    // another path.
    function isFullKeyPath(path) { return /^m(\/\d+'?)+$/.test(path || '') && !hasPathNumberTooBig(path); }
    function hasPathNumberTooBig(path) {
      return ((path || '').match(/\d+/g) || []).some(n => Number(n) >= 0x80000000);
    }

    function hasKeyOrigin(u) {
      return !!(isValidFingerprint(u.xfp) && isFullKeyPath(u.derivationPath) && u.pubkey);
    }
    function inputsMissingKeyOrigin(utxos) {
      return utxos.filter(u => !u.wif && !hasKeyOrigin(u));
    }
    function missingKeyOriginMessage(noKey) {
      const list = noKey.map(u => {
        const parts = [];
        if (!u.xfp) parts.push('fingerprint');
        else if (!isValidFingerprint(u.xfp)) parts.push('valid fingerprint, 8 hex characters');
        if (!u.derivationPath) parts.push('path');
        else if (!isFullKeyPath(u.derivationPath)) parts.push(`full path starting with m/, now "${u.derivationPath}"`);
        if (!u.pubkey) parts.push('public key');
        return `  ${u.txid}:${u.vout}  (missing: ${parts.join(', ')})`;
      }).join('\n');
      const partial = noKey.filter(u => u.derivationPath && !isFullKeyPath(u.derivationPath)).length;
      const pathFix = !partial ? '' :
        `Full path needed: some extended keys do not say where they sit below the master key. Open ` +
        `"Hardware wallet details" on ${partial === 1 ? 'that input' : 'those inputs'} and type the whole path from your wallet, e.g. ` +
        `m/84'/0'/0'/0/5, and type the master fingerprint in the wallet's label.\n\n`;
      const zpubFix = partial === noKey.length ? '' :
        `Fix: find this wallet's coins by its zpub/xpub instead of the address, then type the master ` +
        `fingerprint once in the wallet's label. Every coin then carries its path and public key.\n` +
        `  Sparrow: open the wallet, Settings tab, Keystore, copy the xPub.\n` +
        `  Coldcard: Advanced/Tools > Export Wallet > Export XPUB (press 2 for zpub).\n\n`;
      return `Cannot create the PSBT: ${plural(noKey.length, 'input')} ${noKey.length === 1 ? 'has' : 'have'} no private key and no complete ` +
        `key origin, so a hardware wallet cannot sign ${noKey.length === 1 ? 'it' : 'them'}:\n\n${list}\n\n` + pathFix + zpubFix +
        `If a software wallet that recognises its own addresses (Bitcoin Core, Sparrow, Electrum) ` +
        `will sign ${noKey.length === 1 ? 'this input' : 'these inputs'} instead, tick the box under "Create transaction to sign".`;
    }

    // True for paths like m/84'/0'/0' (every segment hardened, <=3 deep): an
    // account, not a key. Key paths end in unhardened chain/index segments.
    function looksLikeAccountPath(path) {
      const segs = (path || '').trim().replace(/^m\/?/i, '').split('/').filter(Boolean);
      if (!segs.length) return false;
      return segs.length <= 3 && segs.every(sg => /['hH]$/.test(sg));
    }

    // Native witness programs: P2WPKH (0014+20B), P2WSH (0020+32B), P2TR (5120+32B).
    // Consensus requires an EMPTY scriptSig when spending any of these.
    function isWitnessProgramScript(scriptPubKeyHex) {
      const spk = (scriptPubKeyHex || '').toLowerCase();
      return (spk.startsWith('0014') && spk.length === 44) ||
             (spk.startsWith('0020') && spk.length === 68) ||
             (spk.startsWith('5120') && spk.length === 68);
    }

    // Map of "txid:vout" -> scriptPubKey hex for every UTXO row on the page.
    function rowScriptsByOutpoint() {
      const map = new Map();
      document.querySelectorAll('#utxoContainer [data-utxo]').forEach(row => {
        const inputs = row.querySelectorAll('input');
        const { txid, vout } = rowCoin(row);
        const spk = (inputs[3] ? inputs[3].value : '').trim().toLowerCase();
        if (txid && Number.isInteger(vout) && spk) map.set(`${txid}:${vout}`, spk);
      });
      return map;
    }

    const LEGACY_SCRIPTSIG_HINT =
      'This is the known Coldcard Q auto-finalize bug: when every input is signed it ' +
      'builds the spend as legacy P2PKH, and the network rejects it ("Witness requires ' +
      'empty scriptSig"). Add the device\'s -signed.psbt (or the PSBT from USB), not ' +
      'its -final.txn / QR transaction, and let this page finalize. When signing serially, ' +
      'sign with the Coldcard Q FIRST so it never sees a fully-signed PSBT.';

    // Rejects a PSBT whose already-finalized inputs spend a witness program with
    // a non-empty scriptSig (the P2PKH-style construction), BEFORE we finalize
    // and extract, so the bad input is named rather than surfacing as an
    // opaque "Can not finalize input #N" or a rejected broadcast.
    function checkPsbtFinalizedInputs(psbt) {
      const bad = [];
      const prevouts = prevoutScripts(psbt);  // the page's rows too: a signer may drop the UTXO data
      psbt.data.inputs.forEach((inp, i) => {
        const txid = Buffer.from(psbt.txInputs[i].hash).reverse().toString('hex');
        if (!isWitnessProgramScript(prevouts.get(`${txid}:${psbt.txInputs[i].index}`))) return;
        if (inp.finalScriptSig && inp.finalScriptSig.length > 0) {
          bad.push(`Input #${i + 1} (${txid}:${psbt.txInputs[i].index})`);
        }
      });
      if (!bad.length) return null;
      return `${bad.join(', ')} spend${bad.length === 1 ? 's' : ''} a native segwit output but ` +
        `${bad.length === 1 ? 'was' : 'were'} finalized with a legacy (P2PKH-style) scriptSig ` +
        `instead of a witness.\n\n${LEGACY_SCRIPTSIG_HINT}`;
    }

    // Same check on a raw transaction, using the page's UTXO rows to learn
    // each input's prevout type (a raw tx carries none of that itself).
    // Inputs that match no row are skipped. Returns an error string or null.
    function checkFinalTxWitness(txHex) {
      let tx;
      // Unparsable input is not this guard's concern (the node rejects it with
      // its own message); only a parsed tx can exhibit the legacy-scriptSig defect.
      try { tx = bitcoin.Transaction.fromHex(txHex); } catch (e) { return null; }
      const rows = rowScriptsByOutpoint();
      const bad = [];
      tx.ins.forEach((txIn, i) => {
        const txid = Buffer.from(txIn.hash).reverse().toString('hex');
        const spk = rows.get(`${txid}:${txIn.index}`);
        if (!spk || !isWitnessProgramScript(spk)) return;
        if (txIn.script.length > 0 || !txIn.witness || txIn.witness.length === 0) {
          bad.push(`Input #${i + 1} (${txid}:${txIn.index})`);
        }
      });
      if (!bad.length) return null;
      return `${bad.join(', ')} spend${bad.length === 1 ? 's' : ''} a native segwit output but ` +
        `${bad.length === 1 ? 'carries' : 'carry'} a scriptSig instead of a witness. The network ` +
        `will reject this transaction.\n\n${LEGACY_SCRIPTSIG_HINT}`;
    }

    // ---------------- Sighash policy ----------------
    // Dustpan never asks for a sighash type, so every signature must lock in
    // the whole transaction: ECDSA with SIGHASH_ALL (0x01), Schnorr with
    // SIGHASH_DEFAULT (64 bytes) or SIGHASH_ALL (65 bytes ending 0x01).
    // Anything else (NONE, SINGLE, ANYONECANPAY, explicit 0x00) would let
    // someone change outputs or inputs after signing. Hard reject, no override.
    //
    // PSBT signature fields are checked by name. For finalized inputs and raw
    // transactions the signatures are located by the prevout type when known
    // (page row first, then the PSBT's own UTXO data) and by structure
    // otherwise. A known type must also match its hash. That alone does not
    // expose every false claim: a script hash can be made from any item of the
    // real witness (an annex, a control block, a signature). So a P2WSH or P2SH
    // type known only from the PSBT is a claim, and what the claim would hide
    // is judged too.
    //
    // What stays undetectable in a finalized input / raw transaction:
    //  - Taproot script path whose leaf script does more than check signatures
    //    (hash locks, branches...): a 65-byte stack item may be plain data, so
    //    it is not judged. (tapScriptSig in a PSBT is always judged.)
    //    The same holds when a PSBT claims such a spend is P2WSH.
    //  - Unknown prevout with a shape no standard spend has.
    // The other way round, one valid spend is refused: a P2WSH known only from
    // the PSBT whose whole witness is a 65-byte script without arguments. It
    // carries no signature, and looks the same as a Taproot signature.
    // Neither is something Dustpan builds; the P2WPKH, P2SH-P2WPKH, P2TR
    // key-path and P2PKH shapes are always judged.
    function sighashName(type) {
      const hex = `0x${type.toString(16).padStart(2, '0')}`;
      if (type === 0) return `SIGHASH_DEFAULT (${hex}, not valid here)`;
      const base = type <= 0xff && { 1: 'SIGHASH_ALL', 2: 'SIGHASH_NONE', 3: 'SIGHASH_SINGLE' }[type & 0x7f];
      return base ? `${base}${type & 0x80 ? '|ANYONECANPAY' : ''} (${hex})` : `unknown sighash type ${hex}`;
    }

    const NOT_WHOLE = 'which does not lock in the whole transaction';
    const UNREADABLE_SIGNATURE = 'has a signature that cannot be read, so what it locks in is unknown';

    // BIP 66 strict DER, with the trailing sighash byte (any value) included.
    function isStrictDerSignature(b) {
      if (b.length < 9 || b.length > 73 || b[0] !== 0x30 || b[1] !== b.length - 3) return false;
      const lenR = b[3];
      if (5 + lenR >= b.length) return false;
      const lenS = b[5 + lenR];
      if (lenR + lenS + 7 !== b.length) return false;
      const intOk = (at, len) => b[at - 2] === 0x02 && len > 0 && !(b[at] & 0x80) &&
        !(len > 1 && b[at] === 0 && !(b[at + 1] & 0x80));
      return intOk(4, lenR) && intOk(6 + lenR, lenS);
    }

    // Each returns a problem description, or null when the signature is fine.
    function ecdsaSigProblem(sig) {
      if (!isStrictDerSignature(sig)) return UNREADABLE_SIGNATURE;
      const type = sig[sig.length - 1];
      return type === 0x01 ? null : `is signed with ${sighashName(type)}, ${NOT_WHOLE}`;
    }
    function schnorrSigProblem(sig) {
      if (sig.length === 64) return null;  // SIGHASH_DEFAULT
      if (sig.length !== 65) return UNREADABLE_SIGNATURE;
      return sig[64] === 0x01 ? null : `is signed with ${sighashName(sig[64])}, ${NOT_WHOLE}`;
    }

    // Script -> [{op, data}] (data null for non-push opcodes), or null if truncated.
    function parseScript(script) {
      const out = [];
      let i = 0;
      while (i < script.length) {
        const op = script[i++];
        if (op > 0x4e) { out.push({ op, data: null }); continue; }
        let len = op;
        if (op >= 0x4c) {
          const n = 1 << (op - 0x4c);  // PUSHDATA1/2/4
          if (i + n > script.length) return null;
          len = 0;
          for (let k = n - 1; k >= 0; k--) len = len * 256 + script[i + k];
          i += n;
        }
        if (i + len > script.length) return null;
        out.push({ op, data: script.slice(i, i + len) });
        i += len;
      }
      return out;
    }

    // Serialized witness (PSBT finalScriptWitness) -> stack items. Throws if malformed.
    function parseWitnessStack(buf) {
      let i = 0;
      const varint = () => {
        const first = buf[i++];
        const n = first === 0xfd ? 2 : first === 0xfe ? 4 : first === 0xff ? 8 : 0;
        if (first === undefined || i + n > buf.length) throw new Error('truncated witness');
        if (!n) return first;
        let v = 0;
        for (let k = n - 1; k >= 0; k--) v = v * 256 + buf[i + k];
        i += n;
        return v;
      };
      const items = [];
      for (let count = varint(); count > 0; count--) {
        const len = varint();
        if (i + len > buf.length) throw new Error('truncated witness');
        items.push(buf.slice(i, i + len));
        i += len;
      }
      if (i !== buf.length) throw new Error('trailing witness data');
      return items;
    }

    // True for a tapscript made only of 32-byte keys, small numbers and
    // signature opcodes (single key, multi_a): every argument is a signature.
    function isSignatureOnlyTapscript(script) {
      const ops = parseScript(script);
      const SIG_OPS = [0xac, 0xad, 0xba];             // CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD
      const OTHER_OPS = [0x9c, 0x9d];                 // NUMEQUAL, NUMEQUALVERIFY
      return !!ops && ops.some(o => SIG_OPS.includes(o.op)) && ops.every(o =>
        (o.data ? o.data.length === 32 : (o.op >= 0x51 && o.op <= 0x60) || SIG_OPS.includes(o.op) || OTHER_OPS.includes(o.op)));
    }

    // Problems with the signatures of one finalized input. spk is the prevout
    // script hex, or '' when unknown. claimed: spk is only the PSBT's word.
    function finalInputSigProblems(scriptSig, witness, spk, claimed = false) {
      const toHex = b => Buffer.from(b).toString('hex');
      const hash160 = b => toHex(bitcoin.crypto.hash160(b));
      const some = list => list.filter(Boolean);
      const mismatch = ['has a signature part that does not match the kind of output it spends'];
      // Scripts whose arguments are not all signatures: judge only the items
      // that are unmistakably ECDSA signatures.
      const derItems = items => some(items.filter(isStrictDerSignature).map(ecdsaSigProblem));
      const pushes = () => (parseScript(scriptSig) || []).filter(o => o.data).map(o => o.data);

      const taproot = (stack) => {
        const items = stack.length > 1 && stack[stack.length - 1][0] === 0x50 ? stack.slice(0, -1) : stack;  // annex
        if (items.length === 1) return some([schnorrSigProblem(items[0])]);
        const control = items[items.length - 1];
        if (!control || control.length < 33 || (control.length - 33) % 32 !== 0) return mismatch;
        const args = items.slice(0, -2);  // drop leaf script and control block
        const problems = derItems(items);  // ECDSA inside "taproot": wrong prevout claim
        if (isSignatureOnlyTapscript(items[items.length - 2])) {
          args.filter(a => a.length).forEach(a => problems.push(schnorrSigProblem(a)));
        }
        return some(problems);
      };
      // Problems of a witness shaped like a Taproot spend; null for any other
      // shape. No runnable P2WSH script starts like an annex (0x50) or a
      // control block (0xc0 and up): both are invalid opcodes.
      const taprootShaped = () => {
        const last = witness[witness.length - 1];
        const stack = witness.length > 1 && last[0] === 0x50 ? witness.slice(0, -1) : witness;
        const end = stack[stack.length - 1];
        if (stack.length === 1) return end.length === 64 || end.length === 65 ? some([schnorrSigProblem(end)]) : null;
        return end.length >= 33 && (end.length - 33) % 32 === 0 && end[0] >= 0xc0 ? taproot(stack) : null;
      };

      if (spk.startsWith('0014') && spk.length === 44) {
        if (witness.length !== 2 || hash160(witness[1]) !== spk.slice(4)) return mismatch;
        return some([ecdsaSigProblem(witness[0])]);
      }
      if (spk.startsWith('0020') && spk.length === 68) {
        const script = witness[witness.length - 1];
        if (!script || toHex(bitcoin.crypto.sha256(script)) !== spk.slice(4)) return mismatch;
        return [...derItems(witness.slice(0, -1)), ...(claimed && taprootShaped() || [])];
      }
      if (spk.startsWith('5120') && spk.length === 68) return taproot(witness);
      if (isP2shScript(spk)) {
        const items = pushes();
        const redeem = items[items.length - 1];
        if (!redeem || hash160(redeem) !== spk.slice(4, 44)) return mismatch;
        if (isWitnessProgramScript(toHex(redeem)) && redeem[0] === 0) {
          return finalInputSigProblems(new Uint8Array(0), witness, toHex(redeem));
        }
        // A claimed redeem script may itself be a signature (P2PK, multisig).
        return derItems(claimed ? [...items, ...witness] : items.slice(0, -1));
      }
      if (/^76a914[0-9a-f]{40}88ac$/.test(spk)) {
        const items = pushes();
        if (items.length !== 2 || hash160(items[1]) !== spk.slice(6, 46)) return mismatch;
        return some([ecdsaSigProblem(items[0])]);
      }

      // Prevout unknown (or no standard type): go by structure. Nothing that
      // looks like a signature means nothing to judge.
      const sigItems = pushes();
      if (!witness.length) return derItems(sigItems);
      if (scriptSig.length) {
        const program = sigItems.length === 1 ? toHex(sigItems[0]) : '';
        if (/^00(14[0-9a-f]{40}|20[0-9a-f]{64})$/.test(program)) {
          return finalInputSigProblems(new Uint8Array(0), witness, program);
        }
        return derItems([...sigItems, ...witness]);
      }
      const last = witness[witness.length - 1];
      const stack = witness.length > 1 && last[0] === 0x50 ? witness.slice(0, -1) : witness;
      const asTaproot = taprootShaped();
      if (asTaproot) return asTaproot;
      if (stack.length === 1) return [];
      const end = stack[stack.length - 1];
      if (stack.length === 2 && end.length === 33 && (end[0] === 0x02 || end[0] === 0x03)) {
        return some([ecdsaSigProblem(stack[0])]);  // P2WPKH: [signature, public key]
      }
      return derItems(stack);
    }

    // The output a PSBT input spends according to the previous transaction in the
    // PSBT; null without one, or when it is unreadable or another transaction.
    // This is the only place a P2PKH input has its amount and script.
    function nonWitnessPrevout(psbt, index) {
      const { nonWitnessUtxo } = psbt.data.inputs[index];
      if (!nonWitnessUtxo) return null;
      const txIn = psbt.txInputs[index];
      try {
        const prev = bitcoin.Transaction.fromBuffer(Buffer.from(nonWitnessUtxo));
        return Buffer.compare(Buffer.from(prev.getHash()), Buffer.from(txIn.hash)) === 0 ? prev.outs[txIn.index] || null : null;
      } catch (e) { return null; }
    }

    // ---------------- Inputs that a signer has finalized ----------------
    // Some signers return finished inputs: Passport Prime all of its own, SeedSigner
    // its Taproot inputs, and those without any UTXO data. This page did not build
    // them, so each one must hold exactly the parts its kind of output needs, and a
    // signature that is valid for this very transaction.
    function isInputFinalized(input) {
      return !!(input.finalScriptSig || input.finalScriptWitness);
    }

    // ECDSA signature (DER and sighash byte) -> the 64 bytes that ecc.verify() takes, or null.
    function compactSignature(sig) {
      if (!isStrictDerSignature(sig)) return null;
      const lenR = sig[3], out = Buffer.alloc(64);
      for (const [end, at, len] of [[32, 4, lenR], [64, 6 + lenR, sig[5 + lenR]]]) {
        const n = Buffer.from(sig.slice(sig[at] === 0 ? at + 1 : at, at + len));  // DER puts a 0 before a high bit
        if (n.length > 32) return null;
        n.copy(out, end - n.length);
      }
      return out;
    }

    function hasPartialSig(input) {
      return !isInputFinalized(input) && !!(input.partialSig && input.partialSig.length);
    }

    // What is wrong with input i, which is final or holds partial signatures, or null.
    // prevouts: { script, value } or null per input. Judges the sighash type and refuses
    // a high S itself. partial: the one of its partial signatures to judge.
    function finalizedInputProblem(psbt, tx, i, prevouts, partial = null) {
      const inp = psbt.data.inputs[i];
      const DONE = partial ? 'was signed' : 'was finished by the signer';
      const ADD_UNSIGNED = 'Add the unsigned PSBT that you gave to the signer as well';
      const MISSING = `${DONE}, but its amount and address are not known here. ${ADD_UNSIGNED}`;
      const SHAPE = partial ? 'was signed with a key that does not belong to its address' : `${DONE}, but not in the way its address needs`;
      const INVALID = `${partial ? 'has' : `${DONE} with`} a signature that is not valid for this transaction. ` +
        'It may belong to another transaction, or the amount may be wrong';
      if (!prevouts[i]) return MISSING;
      const script = Buffer.from(prevouts[i].script), spk = script.toString('hex');
      const scriptSig = Buffer.from(inp.finalScriptSig || []);
      let witness = inp.finalScriptWitness ? parseWitnessStack(inp.finalScriptWitness) : [];
      const ecdsa = (sig, pubkey, hashFor) => {
        const problem = ecdsaSigProblem(sig);
        if (problem) return problem;
        const rs = compactSignature(sig);
        // Strict: nodes do not relay a high S.
        return rs && ecc.verify(hashFor(0x01), pubkey, rs, true) ? null : INVALID;
      };
      const isHash = (pubkey, hash) => Buffer.from(bitcoin.crypto.hash160(pubkey)).toString('hex') === hash;

      if (isTaprootScript(spk)) {
        if (scriptSig.length || witness.length !== 1) return SHAPE;  // key path only
        if (prevouts.includes(null)) return MISSING.replace('its amount and address are', 'the amount and address of every input are');
        const sig = witness[0];
        const problem = schnorrSigProblem(sig);
        if (problem) return problem;
        const hash = tx.hashForWitnessV1(i, prevouts.map(o => o.script), prevouts.map(o => BigInt(o.value)), sig.length === 65 ? sig[64] : 0);
        return ecc.verifySchnorr(hash, script.subarray(2), sig.slice(0, 64)) ? null : INVALID;
      }
      if (/^76a914[0-9a-f]{40}88ac$/.test(spk)) {
        const parts = partial ? [{ data: partial.signature }, { data: partial.pubkey }] : parseScript(scriptSig) || [];
        if (witness.length || parts.length !== 2 || !parts[0].data || !parts[1].data) return SHAPE;
        const [sig, pubkey] = parts.map(o => o.data);
        if (!isHash(pubkey, spk.slice(6, 46))) return SHAPE;
        return ecdsa(sig, pubkey, type => tx.hashForSignature(i, script, type));
      }
      let program = script;
      if (isP2shScript(spk)) {
        program = partial ? Buffer.from(inp.redeemScript || []) : scriptSig.subarray(1);  // nested SegWit: one push, of the P2WPKH program
        if ((!partial && scriptSig[0] !== 22) || !isHash(program, spk.slice(4, 44))) program = null;
      } else if (scriptSig.length) return SHAPE;
      if (!program || program.length !== 22 || program[0] !== 0 || program[1] !== 20) {
        if (partial) {  // multisig and the like: bitcoinjs finalizes it, if the PSBT has its scripts
          return program && (inp.witnessScript || !/^0020[0-9a-f]{64}$/.test(program.toString('hex'))) ? null
            : `was signed, but the script behind its address is not known here, or the key does not belong to it. ${ADD_UNSIGNED}`;
        }
        return 'was finished by the signer, and this page can check that only for a single key: legacy (P2PKH), ' +
          'nested SegWit, native SegWit and Taproot. Add a signed file in which this input is signed but not finalized';
      }
      if (partial) witness = [partial.signature, partial.pubkey];
      if (witness.length !== 2 || witness[1].length !== 33 || !isHash(witness[1], program.toString('hex', 2))) return SHAPE;
      const code = bitcoin.payments.p2pkh({ hash: program.subarray(2) }).output;
      return ecdsa(witness[0], witness[1], type => tx.hashForWitnessV0(i, code, BigInt(prevouts[i].value), type));
    }

    // The P2WPKH program behind a P2SH script: what the input holds, or from the key that
    // signed it or the row's key. Null unless it hashes to the script.
    function nestedRedeemScript(inp, row, spk, network) {
      if (!isP2shScript(spk)) return null;
      const held = [inp.redeemScript, inp.finalScriptSig && inp.finalScriptSig.slice(1)].find(script => script && script.length === 22 &&
        script[0] === 0 && script[1] === 20 && Buffer.from(bitcoin.crypto.hash160(script)).toString('hex') === spk.slice(4, 44));
      if (held) return Buffer.from(held);
      const keys = [...(inp.partialSig || []).map(sig => sig.pubkey), row && inputPubkey(row, network)];
      return keys.map(pubkey => p2shP2wpkhRedeemScript(pubkey, spk, network)).find(Boolean) || null;
    }

    // Checks every finalized input and every partial signature, before a key on this page
    // is used. SeedSigner returns nothing but the signatures. So a missing amount and script
    // are filled in from the page, for the inputs still to be signed here too: signatures,
    // finalizing and the fee limit of extractTransaction() need them. What the PSBT has
    // itself is never replaced. A row's amount is taken only where the signature commits to
    // it: legacy P2PKH and P2SH need the previous transaction. Returns an error or null.
    function checkFinalizedInputs(psbt) {
      const inputs = psbt.data.inputs, network = getSelectedNetwork();
      if (!inputs.some(inp => isInputFinalized(inp) || hasPartialSig(inp))) return null;
      const rows = new Map(gatherInputs().map(u => [`${u.txid}:${u.vout}`, u]));
      const outpoints = psbt.txInputs.map(txIn => `${Buffer.from(txIn.hash).reverse().toString('hex')}:${txIn.index}`);
      const problems = [];
      inputs.forEach((inp, i) => {
        if (inp.witnessUtxo || inp.nonWitnessUtxo) return;
        const row = rows.get(outpoints[i]), raw = rawTxCache.get(outpoints[i].split(':')[0]);
        const spk = row ? row.scriptPubKey.toLowerCase() : '';
        if (row && row.value >= 0 && (isWitnessProgramScript(spk) || nestedRedeemScript(inp, row, spk, network))) {
          psbt.updateInput(i, { witnessUtxo: { script: hexToBytes(spk), value: BigInt(row.value) } });
        } else if (raw) psbt.updateInput(i, { nonWitnessUtxo: Buffer.from(raw, 'hex') });
      });
      const prevouts = inputs.map((inp, i) => nonWitnessPrevout(psbt, i) || inp.witnessUtxo || null);
      const tx = bitcoin.Transaction.fromBuffer(psbt.data.getTransaction());
      inputs.forEach((inp, i) => {
        const partials = hasPartialSig(inp) ? inp.partialSig : [];
        if (!isInputFinalized(inp) && !partials.length) return;
        if (partials.length && prevouts[i] && !inp.redeemScript) {
          const redeemScript = nestedRedeemScript(inp, rows.get(outpoints[i]), Buffer.from(prevouts[i].script).toString('hex'), network);
          if (redeemScript) psbt.updateInput(i, { redeemScript });
        }
        let problem;
        try {
          problem = (partials.length ? partials : [null]).map(partial => finalizedInputProblem(psbt, tx, i, prevouts, partial)).find(Boolean);
        } catch (e) { problem = `was ${partials.length ? 'signed' : 'finished by the signer'}, but could not be checked (${e.message || e})`; }
        if (problem) problems.push(`Input #${i + 1} (${outpoints[i]}) ${problem}.`);
      });
      return problems.length ? `${problems.join('\n')}\n\nNothing was signed here.` : null;
    }

    // Finalizes what is not final yet. An input that arrived final can still hold the
    // partial signature or key origin of another copy: BIP 174 drops those.
    function finalizeRemainingInputs(psbt) {
      psbt.data.inputs.forEach((inp, i) => {
        if (!isInputFinalized(inp)) return void countingFromOne(() => psbt.finalizeInput(i));
        const keep = ['witnessUtxo', 'nonWitnessUtxo', 'finalScriptSig', 'finalScriptWitness', 'unknownKeyVals'];
        Object.keys(inp).filter(key => !keep.includes(key)).forEach(key => delete inp[key]);
      });
    }

    // Prevout script hex per outpoint: a PSBT's own UTXO data, overridden by
    // the page's rows.
    function prevoutScripts(psbt) {
      const map = new Map();
      if (psbt) {
        psbt.data.inputs.forEach((inp, i) => {
          const txIn = psbt.txInputs[i];
          const txid = Buffer.from(txIn.hash).reverse().toString('hex');
          const prevout = nonWitnessPrevout(psbt, i) || inp.witnessUtxo;
          if (prevout) map.set(`${txid}:${txIn.index}`, Buffer.from(prevout.script).toString('hex'));
        });
      }
      rowScriptsByOutpoint().forEach((spk, outpoint) => map.set(outpoint, spk));
      return map;
    }

    // Runs problemsOf(i, outpoint) for every input and renders one error
    // string, or null. A checker crash is a rejection, never a pass.
    function sighashReport(txInputs, problemsOf) {
      const lines = [];
      txInputs.forEach((txIn, i) => {
        const outpoint = `${Buffer.from(txIn.hash).reverse().toString('hex')}:${txIn.index}`;
        let problems;
        try { problems = problemsOf(i, outpoint); }
        catch (e) { problems = [`could not be checked (${e.message || e})`]; }
        [...new Set(problems)].forEach(p => lines.push(`Input #${i + 1} (${outpoint}) ${p}`));
      });
      if (!lines.length) return null;
      return `${lines.join('\n')}\n\nDustpan only accepts signatures that lock in every input and output. ` +
        `Otherwise someone else could change where the money goes, or what is spent, after signing.\n\n` +
        `Sign again with the default sighash (ALL).`;
    }

    // Sighash policy on a PSBT: declared type, partial and final signatures.
    function checkPsbtSighashes(psbt) {
      const prevouts = prevoutScripts(psbt), onPage = rowScriptsByOutpoint();
      return sighashReport(psbt.txInputs, (i, outpoint) => {
        const inp = psbt.data.inputs[i];
        const spk = prevouts.get(outpoint) || '';
        const isTaproot = spk ? isTaprootScript(spk)
          : !!(inp.tapInternalKey || inp.tapKeySig || (inp.tapBip32Derivation && inp.tapBip32Derivation.length));
        const problems = [];
        if (inp.sighashType !== undefined && inp.sighashType !== 0x01 && !(isTaproot && inp.sighashType === 0x00)) {
          problems.push(`asks for ${sighashName(inp.sighashType)}, ${NOT_WHOLE}`);
        }
        (inp.partialSig || []).forEach(s => problems.push(ecdsaSigProblem(s.signature)));
        if (inp.tapKeySig) problems.push(schnorrSigProblem(inp.tapKeySig));
        (inp.tapScriptSig || []).forEach(s => problems.push(schnorrSigProblem(s.signature)));
        if (inp.finalScriptSig || inp.finalScriptWitness) {
          problems.push(...finalInputSigProblems(inp.finalScriptSig || new Uint8Array(0),
            inp.finalScriptWitness ? parseWitnessStack(inp.finalScriptWitness) : [], spk, !onPage.has(outpoint)));
        }
        return problems.filter(Boolean);
      });
    }

    // Sighash policy on a raw transaction. Undecodable hex returns null: the
    // callers' decode step rejects it with its own message.
    function checkFinalTxSighashes(txHex, psbt = null) {
      let tx;
      try { tx = bitcoin.Transaction.fromHex(txHex); } catch (e) { return null; }
      const prevouts = prevoutScripts(psbt), onPage = rowScriptsByOutpoint();
      return sighashReport(tx.ins, (i, outpoint) =>
        finalInputSigProblems(tx.ins[i].script, tx.ins[i].witness || [], prevouts.get(outpoint) || '',
          !onPage.has(outpoint)));
    }

    // Everything a finalized transaction must pass before it is kept or sent.
    function checkFinalTx(txHex, psbt = null) {
      return checkFinalTxWitness(txHex) || checkFinalTxSighashes(txHex, psbt);
    }

    function isP2shScript(scriptPubKeyHex) {
      const spk = (scriptPubKeyHex || '').toLowerCase();
      return spk.startsWith('a914') && spk.length === 46 && spk.endsWith('87');
    }

    // The row's compressed public key, from an explicit (validated) pubkey
    // field or the WIF. Null when neither is available.
    function inputPubkey(u, network) {
      if (u.pubkey && /^[0-9a-f]{66}$/i.test(u.pubkey.trim())) {
        return Buffer.from(u.pubkey.trim(), 'hex');
      }
      if (u.wif) {
        try { return Buffer.from(ECPair.fromWIF(u.wif, network).publicKey); }
        catch (e) { /* fall through */ }
      }
      return null;
    }

    // For a P2SH-P2WPKH input, the redeemScript is the P2WPKH program of the
    // pubkey. Returns null unless hash160(redeemScript) is the hash inside the
    // P2SH scriptPubKey -- a wrong key must not be attached to the input.
    function p2shP2wpkhRedeemScript(pubkey, scriptPubKeyHex, network) {
      if (!pubkey || !isP2shScript(scriptPubKeyHex)) return null;
      try {
        const redeem = Buffer.from(bitcoin.payments.p2wpkh({ pubkey, network }).output);
        const expected = scriptPubKeyHex.toLowerCase().slice(4, 44);
        const actual = Buffer.from(bitcoin.crypto.hash160(redeem)).toString('hex');
        return actual === expected ? redeem : null;
      } catch (e) {
        return null;
      }
    }

    // Resolves the INTERNAL (untweaked) x-only key for a taproot input, from
    // whichever source the row has: an explicit pubkey (xpub/HW derivation) or
    // the WIF itself. Returns null when neither is available.
    function taprootInternalKey(u, network) {
      // Buffer.from(hex) never throws on bad hex -- it silently returns a
      // short buffer -- so a typo'd pubkey would shadow a valid WIF on the
      // same row and only surface later as an opaque addInput() error.
      // Accept a 33-byte compressed key or a 32-byte x-only key, else fall
      // through to the WIF.
      if (u.pubkey && /^(?:[0-9a-f]{66}|[0-9a-f]{64})$/i.test(u.pubkey.trim())) {
        try { return toXOnly(Buffer.from(u.pubkey.trim(), 'hex')); } catch (e) { /* fall through */ }
      }
      if (u.wif) {
        try { return toXOnly(Buffer.from(ECPair.fromWIF(u.wif, network).publicKey)); }
        catch (e) { /* fall through */ }
      }
      return null;
    }

    // bitcoinjs counts inputs from 0 in its errors; every message here counts from 1.
    function countingFromOne(work) {
      try { return work(); } catch (e) {
        throw new Error(String(e.message || e).replace(/\binput #(\d+)/gi,
          (all, n) => all.replace(n, Number(n) + 1)));
      }
    }

    // True when a PSBT input already carries a signature (partial or final),
    // so it must not be signed again.
    function isInputSigned(input) {
      if (!input) return false;
      return !!(
        (input.partialSig && input.partialSig.length) ||
        input.tapKeySig ||
        (input.tapScriptSig && input.tapScriptSig.length) ||
        input.finalScriptSig ||
        input.finalScriptWitness
      );
    }

    // Signs one PSBT input with a WIF, handling the taproot key-path case.
    // A P2TR key-path spend must be signed with the TWEAKED key, while the
    // PSBT carries the INTERNAL key in tapInternalKey -- signing taproot with
    // a raw ECPair (as this code used to) produces an input that can never be
    // finalized. Throws on failure so callers can report which input failed.
    function signInputWithWif(psbt, index, wif, network) {
      const kp = ECPair.fromWIF(wif, network);
      const input = psbt.data.inputs[index];
      const prevout = input && (input.witnessUtxo || nonWitnessPrevout(psbt, index));
      const spk = prevout ? Buffer.from(prevout.script).toString('hex') : '';

      // Decide taproot the way bitcoinjs does: from the prevout script when
      // we have it, else from the taproot-only fields. A third-party PSBT
      // may carry nonWitnessUtxo instead of witnessUtxo for a P2TR input.
      const isTaproot = isTaprootScript(spk) || !!(input && (
        input.tapInternalKey ||
        (input.tapBip32Derivation && input.tapBip32Derivation.length)));

      if (isTaproot) {
        // Issue #1: creation already attaches the correct internal key when
        // known. A missing tapInternalKey is filled in only when this WIF's
        // key actually corresponds to the input's locking script; otherwise
        // refuse rather than attach a wrong key.
        if (!input.tapInternalKey) {
          if (!wifMatchesTaprootScript(kp, spk)) {
            throw new Error(
              'Taproot input is missing tapInternalKey and this WIF does not ' +
              'correspond to the locking script');
          }
          psbt.updateInput(index, {
            tapInternalKey: toXOnly(Buffer.from(kp.publicKey)),
          });
        }
        const tweaked = kp.tweak(
          bitcoin.crypto.taggedHash('TapTweak', toXOnly(Buffer.from(kp.publicKey)))
        );
        psbt.signInput(index, tweaked);
      } else {
        // An uploaded P2SH-P2WPKH input may lack its redeemScript; attach it
        // (verified against the scriptPubKey hash) so signing can proceed.
        if (isP2shScript(spk) && !input.redeemScript) {
          const redeemScript = p2shP2wpkhRedeemScript(Buffer.from(kp.publicKey), spk, network);
          if (redeemScript) psbt.updateInput(index, { redeemScript });
        }
        psbt.signInput(index, kp);
      }
    }

    // Key-origin fields for one output, or null to leave it completely bare.
    // All or nothing: the fields are returned together, so a failure half-way
    // cannot leave partial metadata on the output. A P2SH output must carry
    // its redeemScript next to bip32Derivation -- a Coldcard rejects the whole
    // PSBT otherwise ("Missing redeem script for output #1").
    function outputOriginFields(o, network) {
      if (!isValidFingerprint(o.xfp) || !o.pubkey || !isFullKeyPath(o.derivationPath)) return null;
      if (!pubkeyCorrespondsToAddress(o.pubkey, o.address, network)) return null;
      try {
        const spk = Buffer.from(bitcoin.address.toOutputScript(o.address, network)).toString('hex');
        const pubkey = Buffer.from(o.pubkey.trim(), 'hex');
        const masterFingerprint = Buffer.from(o.xfp, 'hex');
        const path = o.derivationPath;
        if (isTaprootScript(spk)) {
          // Hardware wallets / decoder need tapInternalKey on Taproot outputs.
          const internal = toXOnly(pubkey);
          return {
            tapInternalKey: internal,
            tapBip32Derivation: [{ masterFingerprint, pubkey: internal, path, leafHashes: [] }],
          };
        }
        const fields = { bip32Derivation: [{ masterFingerprint, pubkey, path }] };
        if (isP2shScript(spk)) {
          fields.redeemScript = p2shP2wpkhRedeemScript(pubkey, spk, network);
          if (!fields.redeemScript) return null;
        }
        return fields;
      } catch (e) {
        return null;
      }
    }

    function createPsbtFromInputs(utxos, outputs, fee, changeAddress, locktime = 0) {
      const network = getSelectedNetwork();
      const psbt    = new bitcoin.Psbt({ network });
      // nLockTime is enforced because every input uses sequence 0xfffffffd
      // (not 0xffffffff). 0 means "valid in any block".
      if (locktime) psbt.setLocktime(locktime);

      // ---------------- add inputs ----------------
      let totalInput = 0;
      for (const u of utxos) {
        const inputData = {
          hash:      u.txid,
          index:     u.vout,
          sequence:  0xfffffffd,               // RBF
        };
        // Built for every row: throws on a script or amount that is no such thing.
        const witnessUtxo = { script: hexToBytes(u.scriptPubKey), value: BigInt(u.value) };

        // Native SegWit and Taproot carry only witnessUtxo: a previous transaction
        // there can make some HW wallets (e.g. Coldcard Q) sign as legacy P2PKH.
        // P2SH may be nested SegWit and carries both. Anything else (P2PKH) carries
        // only its previous transaction: BIP 174 keeps witnessUtxo for witness
        // inputs, and Sparrow refuses the whole PSBT otherwise.
        const spk = u.scriptPubKey.toLowerCase();
        const isNativeSegwit = isWitnessScript(spk);
        if (isNativeSegwit || isP2shScript(spk)) inputData.witnessUtxo = witnessUtxo;
        const rawHex = rawTxCache.get(u.txid);
        if (rawHex && !isNativeSegwit) {
          inputData.nonWitnessUtxo = Buffer.from(rawHex, 'hex');
        }

        // Taproot inputs need the internal key: bitcoinjs cannot build the
        // key-path witness (and finalizeAllInputs throws) without it. When the
        // key is not derivable here (address-fetched input, no WIF/xpub) the
        // PSBT is still built -- an external signer adds the key itself --
        // and only signInputWithWif refuses.
        const isTaproot = isTaprootScript(spk);
        // A key that does not lock this coin: its origin (or Taproot internal
        // key) would point the signer at the wrong key.
        if (u.pubkey && isSingleKeyScript(spk) && !pubkeyMatchesScript(u.pubkey, spk, network)) {
          throw new Error(`Input ${u.txid}:${u.vout}: the public key does not match this input's script. ` +
            'Correct the public key (or the xpub and path it comes from) under "Hardware wallet details", or clear it.' +
            (isP2shScript(spk) ? ' For P2SH inputs only P2SH-P2WPKH (nested SegWit) is supported: ' +
              'if this coin is any other kind of P2SH, clear the key.' : ''));
        }
        if (isTaproot) {
          const internalKey = taprootInternalKey(u, network);
          if (internalKey) inputData.tapInternalKey = internalKey;
        }

        // P2SH-P2WPKH inputs need the redeemScript (the wrapped P2WPKH
        // program) or bitcoinjs refuses to sign: "scriptPubkey is P2SH but
        // redeemScript missing". Derivable from the row's pubkey or WIF.
        if (isP2shScript(spk)) {
          const redeemScript = p2shP2wpkhRedeemScript(inputPubkey(u, network), spk, network);
          if (redeemScript) inputData.redeemScript = redeemScript;
        }

        // Key identification for HW wallets. Taproot uses tapBip32Derivation
        // with the x-only key; only pre-taproot inputs use bip32Derivation.
        // No full path: no origin at all rather than a wrong one.
        if (u.xfp && u.pubkey && isFullKeyPath(u.derivationPath)) {
          if (!isValidFingerprint(u.xfp)) {
            throw new Error(`Input ${u.txid}:${u.vout}: the master fingerprint must be 8 hex characters.`);
          }
          if (isTaproot) {
            inputData.tapBip32Derivation = [{
              masterFingerprint: Buffer.from(u.xfp, 'hex'),
              pubkey: toXOnly(Buffer.from(u.pubkey, 'hex')),
              path: u.derivationPath,
              leafHashes: [],
            }];
          } else {
            inputData.bip32Derivation = [{
              masterFingerprint: Buffer.from(u.xfp, 'hex'),
              pubkey: Buffer.from(u.pubkey, 'hex'),
              path: u.derivationPath,
            }];
          }
        }

        psbt.addInput(inputData);
        totalInput += u.value;
      }

      // ---------------- add outputs ----------------
      // Attach bip32Derivation / tapBip32Derivation only when fingerprint,
      // path, and pubkey are all genuinely known (issue #2). Never invent them.
      let totalOutput = 0;
      for (const [i, o] of outputs.entries()) {
        // bitcoinjs would repeat the text it cannot read, which could be a key.
        try { bitcoin.address.toOutputScript(o.address, network); } catch {
          throw new Error(`Output #${i + 1}: this is not an address of the selected network.`);
        }
        const outData = {
          address: o.address,
          value:   BigInt(o.value),
        };
        const origin = outputOriginFields(o, network);
        if (origin) Object.assign(outData, origin);
        psbt.addOutput(outData);
        totalOutput += o.value;
      }

      // fee = totalInput - totalOutput (implicit)
      if (totalOutput > totalInput)
        throw new Error('Outputs exceed total input!');

      return psbt;
    }


    function downloadPsbt(psbt) {
      const blob = new Blob([psbt.toBuffer()], { type: 'application/octet-stream' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'unsigned.psbt';
      link.click();
    }

    function renderQrToCanvas(matrix, canvas, fixedPixels) {
      const size = matrix.length;
      const marginPx = 16; // fixed pixel margin for consistent pattern size
      const totalPixels = fixedPixels || (size * 4 + 2 * marginPx);
      const cellSize = (totalPixels - 2 * marginPx) / size;
      if (canvas.width !== totalPixels || canvas.height !== totalPixels) {
        canvas.width = totalPixels;
        canvas.height = totalPixels;
      }
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, totalPixels, totalPixels);
      ctx.fillStyle = '#000000';
      for (let row = 0; row < size; row++) {
        for (let col = 0; col < size; col++) {
          if (matrix[row][col]) {
            const x = Math.round(marginPx + col * cellSize);
            const y = Math.round(marginPx + row * cellSize);
            const w = Math.round(marginPx + (col + 1) * cellSize) - x;
            const h = Math.round(marginPx + (row + 1) * cellSize) - y;
            ctx.fillRect(x, y, w, h);
          }
        }
      }
    }

    // ---------------- Intent integrity (H4) ----------------
    // Freeze the Create-step outputs so a substituted signed PSBT / raw tx
    // cannot be finalized or broadcast without either matching that intent or
    // an explicit confirmation of destinations and amounts.

    function outsFromPsbtOrTx(hexOrPsbt) {
      return intentFromPsbtOrTx(hexOrPsbt).outs;
    }

    // Full intent: inputs (outpoints + sequences), outputs, version, locktime.
    // Comparing only outputs would miss fee theft via input substitution.
    function intentFromPsbtOrTx(hexOrPsbt) {
      const network = getSelectedNetwork();
      let version = 2, locktime = 0, inputs = [], outs = [];
      const mapOut = (o) => ({
        scriptHex: Buffer.from(o.script).toString('hex'),
        value: Number(o.value),
        address: (() => { try { return bitcoin.address.fromOutputScript(o.script, network); } catch { return null; } })(),
      });
      const mapIn = (txIn) => ({
        hash: Buffer.from(txIn.hash).reverse().toString('hex'),
        index: txIn.index,
        sequence: Number(txIn.sequence >>> 0),
      });
      if (typeof hexOrPsbt === 'string') {
        const hex = hexOrPsbt.trim().toLowerCase();
        if (hex.startsWith('70736274ff')) {
          const psbt = bitcoin.Psbt.fromHex(hex, { network });
          version = psbt.version;
          locktime = psbt.locktime;
          inputs = psbt.txInputs.map(mapIn);
          outs = psbt.txOutputs.map(mapOut);
        } else {
          const tx = bitcoin.Transaction.fromHex(hex);
          version = tx.version;
          locktime = tx.locktime;
          inputs = tx.ins.map(mapIn);
          outs = tx.outs.map(mapOut);
        }
      } else {
        const psbt = hexOrPsbt;
        version = psbt.version;
        locktime = psbt.locktime;
        inputs = psbt.txInputs.map(mapIn);
        outs = psbt.txOutputs.map(mapOut);
      }
      return { version, locktime, inputs, outs, network: document.getElementById('network').value };
    }

    function freezeIntentFromPsbt(psbt) {
      intentSnapshot = intentFromPsbtOrTx(psbt);
      createdForm = null;  // belongs to an earlier Create; the handler sets the new one
      return intentSnapshot;
    }

    function clearIntent() { intentSnapshot = null; createdForm = null; }

    // What the form says the transaction is: coins spent, destinations and
    // amounts, lock time. Keys (WIF, fingerprint, path) are not part of it.
    // The fee is implied: inputs minus outputs.
    function formState(utxos, outputs, locktime) {
      return {
        content: JSON.stringify([
          utxos.map(u => [u.txid, u.vout, u.value, u.scriptPubKey.toLowerCase()]),
          outputs.map(o => [o.address, o.value]),
        ]),
        locktime: locktime.error ? 'invalid' : locktime.value,
        // While the height field follows the chain tip, a new tip is not an edit.
        autoHeight: getLocktimeMode() === 'block' && locktimeAuto,
      };
    }

    function formChangedSinceCreate() {
      if (!createdForm) return false;
      recalcWipeOutput();  // as Create does before reading the outputs
      const now = formState(gatherInputs(), gatherOutputs(), validateLocktime());
      if (now.content !== createdForm.content) return true;
      if (now.autoHeight && createdForm.autoHeight) return false;
      return now.locktime !== createdForm.locktime;
    }

    // The question to ask first, or null. outs: the outputs of the transaction
    // actually being signed or sent, never the form's.
    function formChangedQuestion(outs) {
      if (!formChangedSinceCreate()) return null;
      return (
        'The form changed after you created this transaction. Those changes are NOT in this transaction.\n\n' +
        `To use the changed form, go back to step 1 and press "${createLabel()}".\n\n` + actuallySends(outs));
    }

    // Ends a question. The list can be longer than the screen, so its size and sum come
    // first, and nothing that the user needs comes after it.
    function actuallySends(outs) {
      const total = outs.reduce((sum, o) => sum + Number(o.value), 0).toLocaleString('en-US');
      return `It will actually send ${outs.length === 1 ? `1 output, ${total} sats` : `${outs.length.toLocaleString('en-US')} outputs, ${total} sats in all`}:\n` +
        formatIntentOuts(outs);
    }

    function formatIntentOuts(outs) {
      return outs.map((o, i) => {
        const btc = (o.value / 1e8).toFixed(8).replace(/\.?0+$/, '');
        return `#${i + 1}: ${Number(o.value).toLocaleString('en-US')} sats (${btc} BTC)\n${o.address || o.scriptHex.slice(0, 20) + '…'}`;
      }).join('\n\n');
    }

    function formatIntentInputs(ins) {
      return ins.map((inp, i) =>
        `  #${i + 1}: ${inp.hash}:${inp.index} seq=${inp.sequence >>> 0}`
      ).join('\n');
    }

    function assertMatchesIntent(hexOrPsbt) {
      if (!intentSnapshot) return { ok: true, skipped: true };
      let got;
      try { got = intentFromPsbtOrTx(hexOrPsbt); }
      catch (e) {
        return { ok: false, error: 'Could not decode transaction to verify against what you created: ' + (e.message || e) };
      }
      const want = intentSnapshot;
      if (Number(got.version) !== Number(want.version)) {
        return { ok: false, error: `Version mismatch: intended ${want.version}, got ${got.version}.` };
      }
      if (Number(got.locktime) !== Number(want.locktime)) {
        return { ok: false, error: `Locktime mismatch: intended ${want.locktime}, got ${got.locktime}.` };
      }
      if (got.inputs.length !== want.inputs.length) {
        return {
          ok: false,
          error: `Input count mismatch: intended ${want.inputs.length}, got ${got.inputs.length}.\n\nIntended:\n${formatIntentInputs(want.inputs)}\n\nGot:\n${formatIntentInputs(got.inputs)}`,
        };
      }
      for (let i = 0; i < want.inputs.length; i++) {
        const a = want.inputs[i], b = got.inputs[i];
        if (a.hash !== b.hash || Number(a.index) !== Number(b.index) || Number(a.sequence) !== Number(b.sequence)) {
          return {
            ok: false,
            error: `Input #${i + 1} does not match the transaction you created.\n\nIntended:\n${formatIntentInputs(want.inputs)}\n\nGot:\n${formatIntentInputs(got.inputs)}`,
          };
        }
      }
      if (got.outs.length !== want.outs.length) {
        return {
          ok: false,
          error: `Output count mismatch: intended ${want.outs.length}, got ${got.outs.length}.\n\nIntended:\n${formatIntentOuts(want.outs)}\n\nGot:\n${formatIntentOuts(got.outs)}`,
        };
      }
      for (let i = 0; i < want.outs.length; i++) {
        if (got.outs[i].scriptHex !== want.outs[i].scriptHex || Number(got.outs[i].value) !== Number(want.outs[i].value)) {
          return {
            ok: false,
            error: `Output #${i + 1} does not match the transaction you created.\n\nIntended:\n${formatIntentOuts(want.outs)}\n\nGot:\n${formatIntentOuts(got.outs)}`,
          };
        }
      }
      return { ok: true };
    }

    // The output a cached previous transaction has at an outpoint: undefined when
    // that transaction is not known, null when it has no such output.
    function cachedPrevout(txid, vout) {
      if (!rawTxCache.has(txid) || !Number.isInteger(vout)) return undefined;
      try {
        const prev = bitcoin.Transaction.fromHex(rawTxCache.get(txid));
        return prev.getId() === txid ? prev.outs[vout] || null : undefined;
      } catch (e) { return undefined; }
    }

    // Coins no signer can sign without their previous transaction: neither SegWit
    // nor nested SegWit with a known redeemScript. A Coldcard and Sparrow refuse the
    // whole PSBT when one lacks it, so Create refuses first. Bitcoin Core is the
    // exception: it adds the previous transactions of its own wallet. So with the
    // software-signer box ticked, a coin without a key here is only asked about.
    function coinsMissingPrevTx(utxos) {
      const network = getSelectedNetwork();
      return utxos.map((u, i) => ({ ...u, name: `Input #${i + 1}` })).filter(u =>
        !isWitnessScript(u.scriptPubKey) && !cachedPrevout(u.txid, u.vout) &&
        // A key of another coin has its own message, in createPsbtFromInputs().
        !(u.pubkey && isSingleKeyScript(u.scriptPubKey) && !pubkeyMatchesScript(u.pubkey, u.scriptPubKey, network)) &&
        !p2shP2wpkhRedeemScript(inputPubkey(u, network), u.scriptPubKey, network));
    }

    // What the addresses of these coins start with, or '' when that differs.
    function addressStart(coins) {
      const mainnet = getSelectedNetwork().pubKeyHash === 0;
      if (coins.every(u => /^76a914[0-9a-f]{40}88ac$/i.test(u.scriptPubKey))) return mainnet ? '1' : 'm or n';
      if (coins.every(u => isP2shScript(u.scriptPubKey.toLowerCase()))) return mainnet ? '3' : '2';
      return '';
    }

    // "1 legacy coin (its address starts with 1)", "60 legacy coins (addresses starting with 1)".
    // A P2SH coin here may be nested SegWit, so it is only called a coin.
    function countLegacy(coins) {
      const start = addressStart(coins);
      const kind = coins.some(u => isP2shScript(u.scriptPubKey)) ? 'coin' : 'legacy coin';
      if (coins.length === 1) return `1 ${kind}${start && ` (its address starts with ${start})`}`;
      return `${coins.length.toLocaleString('en-US')} ${kind}s${start && ` (addresses starting with ${start})`}`;
    }

    // Both ways give the row a public key, from which its redeemScript follows. A WIF
    // in the fetch field would not do: that looks up SegWit and Taproot addresses only.
    function nestedHint(coins) {
      const nested = coins.filter(u => isP2shScript(u.scriptPubKey));
      if (!nested.length) return '';
      const start = addressStart(nested);
      return `\n\nA nested SegWit coin (its address starts with ${start}) does not need its previous transaction if you enter ` +
        `its private key (WIF) in its row, or add it with the wallet's ${start === '3' ? 'ypub' : 'upub'} instead of its address.`;
    }

    // How the online page helps with coins that the offline file refuses. '' when all are P2SH:
    // a fitting key would have made them nested SegWit, so what nestedHint() says is the only way.
    function offlineRoute(utxos, missing) {
      if (missing.every(u => isP2shScript(u.scriptPubKey))) return '';
      const keys = utxos.filter(u => u.wif).length, others = utxos.length - keys;
      const create = 'click "Create transaction to sign" and download the file.';
      const combine = 'click "Combine signatures and review".';
      const enter = 'Enter the destination address and the fee rate there.';
      if (!keys) {
        return `\n\n1. On the online page, add every coin by hand with the details you entered here. ${enter} Then ${create}` +
          '\n2. Sign that file with your wallet.' +
          `\n3. Open step 2 (Send) there${intentSnapshot ? '' : ' or on this offline page'}, add the signed file and ${combine}`;
      }
      const network = getSelectedNetwork();
      const uncompressed = missing.some(u => u.wif && !ECPair.fromWIF(u.wif, network).compressed);
      return `\n\n1. On the online page, add ${!others ? `${keys === 1 ? 'this coin' : 'every coin'} by its address`
        : 'each coin that has a private key here by its address, and the others by hand with the details you entered here'}. ` +
        `Never enter a private key there. Remove any coin there that is not entered here. ${enter}` +
        (uncompressed ? ` Choose a fee rate about a quarter higher, because a key starting with ${network.pubKeyHash === 0 ? '5' : '9'} makes the transaction larger.` : '') +
        `\n2. Tick "Inputs with no private key and no key origin will be signed by a software wallet…", ${create}` +
        (others ? '\n3. Sign that file with the wallet of the other coins.\n4. ' : '\n3. ') +
        // A file for another transaction than the one created before is refused.
        'Back on this offline page, ' + (intentSnapshot ? 'click step 1 (Build) to clear the page, and enter the coins and keys again. Then ' : '') +
        `open step 2 (Send), add the ${others ? 'signed ' : ''}file and ${others ? combine : 'click "Sign and review".'}`;
    }

    function missingPrevTxProblem(utxos) {
      const softwareSigner = document.getElementById('softwareSignerOverride').checked;
      const missing = coinsMissingPrevTx(utxos).filter(u => u.wif || !softwareSigner);
      if (!missing.length) return null;
      const one = missing.length === 1;
      const names = shortList(missing.map(u => u.name));
      const what = `${countLegacy(missing)} cannot be signed without ${one ? 'its previous transaction' : 'their previous transactions'}`;
      if (window.__OFFLINE_BUILD__) {
        return `${what}, which this offline build cannot look up: ${names}.\n\n` +
          `Nothing was created.${offlineRoute(utxos, missing)}${nestedHint(missing)}`;
      }
      return `${what}, and ${one ? 'that' : 'those'} could not be fetched: ${names}.\n\n` +
        `Nothing was created. Try again in a moment. If it keeps failing, ${!usesMempoolSpace() ? 'your node needs txindex=1'
          : one ? 'remove this coin and sweep it later' : 'remove these coins and sweep them later'}.${nestedHint(missing)}`;
    }

    // Every amount and script known for one coin must agree: the page's rows,
    // each PSBT's witnessUtxo, its previous transaction when that has the right
    // txid, and the one this page fetched. Without a PSBT it checks the rows,
    // which Create does before it builds anything. A key signs over the PSBT's amount while the user sees the
    // page's, so a disagreement must stop everything before any signing.
    // An amount or script that is missing or unreadable is no disagreement.
    function checkPrevoutsAgree(...psbts) {
      const known = new Map();  // outpoint -> [{ from, value, script }]
      const add = (outpoint, from, value, script) => {
        if (!known.has(outpoint)) known.set(outpoint, []);
        known.get(outpoint).push({ from, value, script });
      };
      gatherInputs().forEach(u => add(`${u.txid}:${u.vout}`, 'this page',
        u.value >= 0 ? BigInt(u.value) : null, u.scriptPubKey.toLowerCase() || null));
      const names = new Map();  // outpoint -> "Input #N (outpoint)"
      if (!psbts.length) {
        gatherInputs().forEach((u, i) => {
          const outpoint = `${u.txid}:${u.vout}`;
          if (!names.has(outpoint)) names.set(outpoint, `Input #${i + 1} (${outpoint})`);
        });
      }
      for (const psbt of psbts) {
        psbt.txInputs.forEach((txIn, i) => {
          const inp = psbt.data.inputs[i];
          const txid = Buffer.from(txIn.hash).reverse().toString('hex');
          const outpoint = `${txid}:${txIn.index}`;
          if (!names.has(outpoint)) names.set(outpoint, `Input #${i + 1} (${outpoint})`);
          const addOut = (from, o) =>
            add(outpoint, from, BigInt(o.value), Buffer.from(o.script).toString('hex'));
          if (inp.witnessUtxo) addOut('the PSBT (witnessUtxo)', inp.witnessUtxo);
          const out = nonWitnessPrevout(psbt, i);
          if (out) addOut('the previous transaction in the PSBT', out);
        });
      }
      const lines = [];
      names.forEach((name, outpoint) => {
        const [txid, vout] = outpoint.split(':');
        const prevout = cachedPrevout(txid, parseInt(vout));
        if (prevout === null) lines.push(`${name}: the previous transaction has no output ${vout}`);
        else if (prevout) {
          add(outpoint, 'the previous transaction', BigInt(prevout.value), Buffer.from(prevout.script).toString('hex'));
        }
        for (const [field, what, show] of [['value', 'amount', v => `${v.toLocaleString('en-US')} sats`], ['script', 'script', v => v]]) {
          const have = (known.get(outpoint) || []).filter(k => k[field] !== null);
          const other = have.find(k => k[field] !== have[0][field]);
          if (other) {
            lines.push(`${name}: the ${what} is ${show(have[0][field])} according to ${have[0].from}, ` +
              `but ${show(other[field])} according to ${other.from}`);
          }
        }
      });
      if (!lines.length) return null;
      return `${lines.join('\n')}\n\nNothing was signed. A wrong amount can hide a much larger fee. ` +
        'Check these coins in a block explorer or your wallet, then create the transaction again.';
    }

    // "Total in / total out / fee" of a PSBT not built here. Each input amount
    // comes from its previous transaction when the PSBT carries it (checked
    // against the txid), else the page's row, else the PSBT's own claim.
    function foreignPsbtTotals(psbt) {
      const rows = new Map(gatherInputs().map(u => [`${u.txid}:${u.vout}`, u.value]));
      const unknown = [];
      let totalIn = 0, claimed = false;
      psbt.txInputs.forEach((txIn, i) => {
        const inp = psbt.data.inputs[i];
        const txid = Buffer.from(txIn.hash).reverse().toString('hex');
        const outpoint = `${txid}:${txIn.index}`;
        const out = nonWitnessPrevout(psbt, i);
        let value = out ? Number(out.value) : undefined;
        if (value === undefined && rows.get(outpoint) >= 0) value = rows.get(outpoint);
        if (value === undefined && inp.witnessUtxo) {
          value = Number(inp.witnessUtxo.value);
          claimed = true;
        }
        if (value === undefined) unknown.push(`#${i + 1}`);
        else totalIn += value;
      });
      const totalOut = psbt.txOutputs.reduce((s, o) => s + Number(o.value), 0);
      const sats = (n) => n.toLocaleString('en-US');
      const lockTime = lockTimeWarning(psbt);
      if (unknown.length) {
        return `Total in: unknown (no amount for input ${unknown.join(', ')})\nTotal out: ${sats(totalOut)} sats\nFee: unknown` + lockTime;
      }
      return `Total in: ${sats(totalIn)} sats\nTotal out: ${sats(totalOut)} sats\n` +
        (totalIn < totalOut ? 'Fee: unknown (the outputs exceed the inputs)' : `Fee: ${sats(totalIn - totalOut)} sats`) +
        (claimed ? '\n(Some input amounts are only what the added PSBT says.)' : '') +
        (isLargeFee(totalIn, totalIn - totalOut) ? `\n\n${minerFee(totalIn, totalIn - totalOut)}, which is unusually high.` : '') + lockTime;
    }

    // '' when it can be sent now. A lock time counts only while an input's sequence is not
    // final. Without a known height (always offline) the block is named, whatever it is.
    function lockTimeWarning(psbt) {
      const value = psbt.locktime, height = value < LOCKTIME_THRESHOLD;
      if (!value || psbt.txInputs.every(txIn => txIn.sequence === 0xffffffff)) return '';
      if (!locktimeIsFuture(value) && !(height && tipHeight === null)) return '';
      const block = `block ${value.toLocaleString('en-US')}`;
      if (height && tipHeight === null) {
        return `\n\nLock time: it can be sent once ${block} is mined. That should be about the current block; a much higher number means a long wait.`;
      }
      return `\n\nLock time: it cannot be sent before ${height ? block : new Date(value * 1000).toLocaleString()}.`;
    }

    // totals: extra lines, given when nothing has been signed here yet.
    function foreignTxQuestion(outs, totals = '') {
      return `This ${totals ? '' : 'finalized '}transaction was not built in this session (or its outputs differ from what you created).\n\n` +
        'Go ahead only if every address and amount below is right.\n\n' +
        (totals ? totals + '\n\n' : '') + actuallySends(outs);
    }

    function finalTxFormQuestion() {
      return intentSnapshot ? formChangedQuestion(outsFromPsbtOrTx(finalTxHex)) : null;
    }

    // The final transaction leaves the page: asks when needed, and resolves to true when
    // that may go on. `act` names it for the button, `nothing` what did not happen.
    async function mayUseFinalTx(question, act, nothing) {
      if (!question) return true;
      const before = pageState();
      return !!(await askAll([[question, `${act} this transaction`, 'Go back']], before, nothing));
    }

    async function acceptFinalTxHex(hex, opts = {}) {
      const clean = String(hex || '').trim().toLowerCase();
      const witErr = checkFinalTx(clean);
      if (witErr) {
        tell('Transaction rejected:\n\n' + witErr);
        return false;
      }
      let decoded = null;
      try { decoded = intentFromPsbtOrTx(clean); } catch (e) { decoded = null; }
      if (!decoded) {
        tell('Not accepting this transaction: could not decode it as a Bitcoin transaction.');
        return false;
      }
      if (intentSnapshot) {
        const check = assertMatchesIntent(clean);
        if (!check.ok) {
          tell('Not accepting this transaction:\n\n' + check.error);
          return false;
        }
      } else if (opts.fromScan || opts.requireConfirm) {
        if (!(await mayUseFinalTx(foreignTxQuestion(decoded.outs), 'Accept', 'The transaction was not accepted'))) return false;
      }
      finalTxHex = clean;
      if (!opts.keepPsbt) finalPsbt = null;
      return true;
    }

    // ---------------- Transaction preview (PSBT Decoder) ----------------
    // Shows the sibling PSBT Decoder's verdict + money-flow diagram for the
    // transaction just built (Create card) or finalized (Broadcast card).
    // Isolation: the decoder runs in an iframe with sandbox="allow-scripts"
    // and WITHOUT allow-same-origin, so it gets an opaque origin and cannot
    // read this page's DOM (where WIFs live) even though both sites are
    // served from the same GitHub Pages host. The transaction is passed in
    // the URL #fragment, which browsers never send to a server. The only
    // message accepted back is its rendered height.
    // The decoder ships with this site as a git submodule (./psbt-decoder),
    // pinned to a reviewed commit, so the preview cannot change under us the
    // way a live sibling site could. Same path in dev and on GitHub Pages.
    const PSBT_DECODER_URL = window.PSBT_DECODER_URL || 'psbt-decoder/';
    // Open the preview by default only for sweeps small enough that the
    // chart fits on screen; larger ones start collapsed with the summary.
    const PREVIEW_OPEN_MAX_INPUTS = 10;

    function decoderNetworkName() {
      const net = document.getElementById('network').value;
      return net === 'testnet' ? 'testnet' : net === 'regtest' ? 'regtest' : 'mainnet';
    }

    function decoderUrl(hex, embed) {
      const q = new URLSearchParams({ network: decoderNetworkName() });
      if (embed) q.set('embed', '1');
      return `${PSBT_DECODER_URL}?${q}#${hex}`;
    }

    function txPreviewInfo(hex) {
      try {
        const isPsbt = hex.toLowerCase().startsWith('70736274ff');
        const psbt = isPsbt ? bitcoin.Psbt.fromHex(hex) : null;
        const tx = isPsbt ? null : bitcoin.Transaction.fromHex(hex);
        const nIn = isPsbt ? psbt.txInputs.length : tx.ins.length;
        const nOut = isPsbt ? psbt.txOutputs.length : tx.outs.length;
        const finalized = !isPsbt || psbt.data.inputs.every(i => i.finalScriptWitness || i.finalScriptSig);
        const summary = `${nIn} input${nIn === 1 ? '' : 's'} \u2192 ${nOut} output${nOut === 1 ? '' : 's'}${finalized ? ' \u00b7 finalized' : ''}`;
        return { nIn, nOut, finalized, summary };
      } catch (e) { return { nIn: 0, nOut: 0, finalized: false, summary: '' }; }
    }

    // The Broadcast preview prefers the finalized PSBT over the raw
    // transaction: the PSBT still carries witnessUtxo/nonWitnessUtxo, so the
    // decoder can show input amounts and the real fee. A raw transaction
    // scanned from a Coldcard Q has no UTXO data, so it falls back to that.
    function renderFinalPreview() {
      let hex = finalTxHex;
      if (finalPsbt) { try { hex = finalPsbt.toHex(); } catch (e) { /* keep raw tx */ } }
      try {
        renderTxPreview('finalTxPreview', hex);
      } catch (previewErr) {
        console.warn('Transaction preview failed:', previewErr);
        const box = document.getElementById('finalTxPreview');
        if (box) {
          box.innerHTML = '';
          const err = document.createElement('div');
          err.className = 'preview-error';
          err.style.cssText = 'color:#e74c3c;padding:0.75rem;border:1px solid rgba(231,76,60,0.4);border-radius:6px;';
          err.textContent = 'The review of what will be sent could not be shown: ' + (previewErr.message || previewErr);
          box.appendChild(err);
        } else {
          tell('The review of what will be sent could not be shown: ' + (previewErr.message || previewErr));
        }
      }
    }

    // Offline build: the decoder is composed at build time (by
    // tools/build-offline.py, from the psbt-decoder submodule's own files --
    // the submodule itself is never edited) into a base64 payload stashed in
    // a <script type="text/plain" id="offlineDecoderDoc"> element. Decoded
    // once and cached, then handed to the iframe via `srcdoc` (there is no
    // psbt-decoder/ directory to point a `src` at inside one file) and driven
    // with a postMessage instead of a URL #fragment, since a srcdoc document
    // has no real location for the decoder's own js/app.js to read.
    let _offlineDecoderDoc = null;
    function getOfflineDecoderDoc() {
      if (_offlineDecoderDoc) return _offlineDecoderDoc;
      const el = document.getElementById('offlineDecoderDoc');
      if (!el) throw new Error('offline decoder document missing (was this built by tools/build-offline.py?)');
      const bin = atob(el.textContent.trim());
      const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
      _offlineDecoderDoc = new TextDecoder('utf-8').decode(bytes);
      return _offlineDecoderDoc;
    }

    function renderTxPreview(containerId, hex) {
      const box = document.getElementById(containerId);
      if (!box) return;
      if (containerId === 'finalTxPreview') hideFinalTxQr();  // it showed the earlier transaction
      if (!hex) { box.style.display = 'none'; box.innerHTML = ''; return; }
      // A new final transaction: a confirmed TXID belongs to the earlier one. Any
      // other message (rejected, outcome unknown) stays to be acted on. A preview
      // on the Create card replaces nothing on the Broadcast card.
      if (containerId === 'finalTxPreview' && broadcastConfirmed()) document.getElementById('broadcastResult').innerText = '';
      const offline = !!window.__OFFLINE_BUILD__;
      box.innerHTML = `
        <div class="tx-preview-toggle">
          <h3>Review what will be sent</h3>
          <button type="button" class="tx-preview-chevron" aria-label="Review what will be sent" aria-expanded="true">&#9660;</button>
          <span><span class="tx-preview-summary"></span><span class="tx-preview-show" hidden> \u00b7 show</span></span>
          ${offline ? '' : '<a class="tx-preview-link" target="_blank" rel="noopener noreferrer">All technical details &#8599;</a>'}
        </div>
        <div class="tx-preview-body">
          <iframe class="tx-preview-frame" title="Review what will be sent (PSBT Decoder)"
                  sandbox="${offline ? 'allow-scripts' : 'allow-scripts allow-popups allow-popups-to-escape-sandbox'}" loading="lazy"></iframe>
          <p class="tx-preview-note">${offline
            ? 'Verdict and money flow rendered by the embedded PSBT Decoder, running fully offline in an isolated frame. Nothing leaves your browser. Verify every destination address and amount.'
            : `Verdict and money flow rendered by <a href="${PSBT_DECODER_URL}" target="_blank" rel="noopener noreferrer">PSBT Decoder</a> in an isolated frame. Nothing leaves your browser. Verify every destination address and amount.`}</p>
        </div>`;
      const info = txPreviewInfo(hex);
      box.querySelector('.tx-preview-summary').textContent = info.summary;
      const frame = box.querySelector('.tx-preview-frame');
      if (offline) {
        const network = decoderNetworkName();
        frame.addEventListener('load', () => {
          // Sandboxed srcdoc frames have an opaque origin, so the target must
          // be '*'; the decoder bootstrap ignores messages whose source is
          // not window.parent (see tools/build-offline.py).
          frame.contentWindow.postMessage({ type: 'psbt-decoder:load', hex, network }, '*');
        }, { once: true });
        frame.srcdoc = getOfflineDecoderDoc();
      } else {
        box.querySelector('.tx-preview-link').href = decoderUrl(hex, false);
        frame.src = decoderUrl(hex, true);
      }
      const body = box.querySelector('.tx-preview-body');
      const chevron = box.querySelector('.tx-preview-chevron');
      const setOpen = (open) => {
        body.style.display = open ? '' : 'none';
        chevron.style.transform = open ? '' : 'rotate(-90deg)';
        chevron.setAttribute('aria-expanded', open);
        box.querySelector('.tx-preview-show').hidden = open;
      };
      if (info.nIn > PREVIEW_OPEN_MAX_INPUTS) setOpen(false);
      box.querySelector('.tx-preview-toggle').addEventListener('click', (e) => {
        if (e.target.closest('a')) return;
        setOpen(body.style.display === 'none');
      });
      box.style.display = 'block';
    }

    window.addEventListener('message', (e) => {
      // Only accept height updates from our own preview iframes (source check).
      // Opaque-origin sandboxed frames report origin "null".
      if (!e.data || e.data.type !== 'psbt-decoder:height') return;
      if (e.origin !== 'null' && e.origin !== location.origin && e.origin !== '') return;
      const h = Number(e.data.height);
      if (!Number.isFinite(h)) return;
      document.querySelectorAll('.tx-preview-frame').forEach(f => {
        if (f.contentWindow === e.source) f.style.height = Math.min(Math.max(h, 160), 8000) + 'px';
      });
    });

    // The final transaction and everything on the page that shows it. What a
    // broadcast answered stays: an unknown outcome still has to be acted on.
    function dropFinalTransaction() {
      finalPsbt = null;
      finalTxHex = null;
      renderTxPreview('finalTxPreview', null);  // hides its QR code too
      document.getElementById('combinedResult').innerText = '';
      document.getElementById('wifSignResult').style.display = 'none';
      document.getElementById('wifSignedTxHex').textContent = '';
      updateBroadcastButton();
    }

    function hideFinalTxQr() {
      document.getElementById('finalTxQrDisplay').style.display = 'none';
      if (window._finalQrInterval) { clearInterval(window._finalQrInterval); window._finalQrInterval = null; }
      blankCanvas('finalTxQrCanvas');
      document.getElementById('showFinalTxQr').textContent = 'Show QR code';
    }

    // A new PSBT after a confirmed broadcast: take the sent transaction off the
    // Broadcast card. Without its TXID it would look ready to broadcast; with it,
    // "Sent to the network" would seem to be about the new one. A transaction
    // that was rejected, or whose outcome is unknown, stays.
    function forgetSentTransaction() {
      if (!broadcastConfirmed()) return;
      dropFinalTransaction();
      document.getElementById('broadcastResult').innerText = '';
      document.getElementById('broadcastSection').style.display = 'none';  // until the next Combine
    }

    function hidePsbtResult() {
      renderTxPreview('psbtPreview', null);
      document.getElementById('psbtResult').style.display = 'none';
      hidePsbtQr();
    }

    function hidePsbtQr() {
      document.getElementById('showQrPsbt').textContent = 'Show QR code to sign';
      if (window._qrInterval) { clearInterval(window._qrInterval); window._qrInterval = null; }
      document.getElementById('qrDisplay').style.display = 'none';
      blankCanvas('psbtQrCanvas');
    }

    // splitQRs() says only this when the data needs more than 1,295 parts
    const isTooLargeForBBQr = err => err.message === 'Cannot make it fit';

    // Which animated QR code shows the unsigned PSBT: 'bbqr' or 'ur'. Kept while the
    // page is open; resetAll() goes back to BBQr.
    let psbtQrFormat = 'bbqr';

    function setPsbtQrFormat(format) {
      psbtQrFormat = format;
      document.querySelectorAll('.qr-format').forEach(b => {
        const on = b.dataset.format === format;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', String(on));
      });
    }

    // Draws lastPsbt in the chosen format. Stops the running animation and blanks the
    // canvas first, so there is never more than one timer, and a failure never leaves
    // the code of an older PSBT. The box around the canvas keeps its size.
    function drawPsbtQr() {
      if (window._qrInterval) { clearInterval(window._qrInterval); window._qrInterval = null; }
      const canvas = document.getElementById('psbtQrCanvas');
      const info = document.getElementById('qrPartInfo');
      const problem = document.getElementById('qrTooLarge');
      const noCode = text => {
        blankCanvas('psbtQrCanvas');
        canvas.style.visibility = 'hidden';
        info.textContent = '';
        problem.textContent = text;
      };
      blankCanvas('psbtQrCanvas');
      canvas.style.visibility = '';
      problem.textContent = '';
      info.textContent = '';
      try {
        drawPsbtQrFrames(canvas, info, noCode);
      } catch (e) {
        noCode('The QR code could not be made. Use "Download for signing (PSBT)".');
        throw e;
      }
    }

    function drawPsbtQrFrames(canvas, info, noCode) {
      const raw = new Uint8Array(lastPsbt.toBuffer());

      if (psbtQrFormat === 'ur') {
        let encoder;
        try {
          encoder = URDecoder.createEncoder(raw);
        } catch (e) {
          if (!(e instanceof RangeError)) throw e;
          noCode('Too large for a UR code. Use "Download for signing (PSBT)".');
          return;
        }
        // One frame at a time, when it is due: with more than one part they never end.
        const showNext = () => renderQrToCanvas(QRGenerator.generateQR(encoder.next(), QRGenerator.EC_L), canvas, 350);
        showNext();
        if (encoder.total > 1) {
          info.textContent = `UR code, ${encoder.total.toLocaleString('en-US')} parts. Keep scanning until the device has them all.`;
          window._qrInterval = setInterval(showNext, 250);
        }
        return;
      }

      let parts;
      try {
        ({ parts } = splitQRs(raw, 'P', { encoding: 'Z', maxVersion: 20 }));
      } catch (e) {
        if (!isTooLargeForBBQr(e)) throw e;
        noCode('Too large for BBQr. Use "Download for signing (PSBT)".');
        return;
      }
      const qrMatrices = parts.map(data => QRGenerator.generateQR(data, QRGenerator.EC_L));

      if (parts.length === 1) {
        renderQrToCanvas(qrMatrices[0], canvas, 350);
      } else {
        let idx = 0;
        function showNext() {
          renderQrToCanvas(qrMatrices[idx], canvas, 350);
          info.textContent = `Part ${idx + 1} of ${parts.length}`;
          idx = (idx + 1) % parts.length;
        }
        showNext();
        window._qrInterval = setInterval(showNext, 250);
      }
    }

    document.querySelectorAll('.qr-format').forEach(button => {
      button.addEventListener('click', () => {
        if (button.dataset.format === psbtQrFormat) return;
        setPsbtQrFormat(button.dataset.format);
        if (lastPsbt && document.getElementById('qrDisplay').style.display !== 'none') drawPsbtQr();
      });
    });

    document.getElementById('downloadPsbt').onclick = () => {
      if (lastPsbt) downloadPsbt(lastPsbt);
    };

    document.getElementById('showQrPsbt').onclick = () => {
      if (!lastPsbt) return;
      const btn = document.getElementById('showQrPsbt');
      const qrDiv = document.getElementById('qrDisplay');

      // Toggle: hide if already showing
      if (qrDiv.style.display !== 'none') {
        hidePsbtQr();
        return;
      }

      qrDiv.style.display = '';
      btn.textContent = 'Hide QR code';
      drawPsbtQr();
    };

    // The largest PSBT a Coldcard Mk4 or Q takes (MAX_TXN_LEN_MK4 in its firmware).
    const COLDCARD_MAX_PSBT = 2 * 1024 * 1024;

    document.getElementById('createPsbt').onclick = async () => {
      if ((creating && creating.session === pageSession) || asking) return;
      const mine = creating = { session: pageSession, progress: '' };
      updateCreateButton();
      try {
        await createTransaction((text, signing) => {
          mine.progress = text;
          mine.signing = signing;
          updateCreateButton();
        });
      } finally {
        if (creating === mine) creating = null;
        updateCreateButton();
      }
    };

    async function createTransaction(showProgress) {
      // After every await below: a reset or network switch since the click means
      // the form now belongs to a new page. Stop without a word; going on would
      // create, or even sign, a transaction nobody asked for.
      const session = pageSession;
      let kept = false;  // this click has replaced lastPsbt
      let base = null;   // the backend its lookups go to
      let left = false;  // that changed while they ran, perhaps back again by now
      try {
        // Before the waits only to answer at once; the check after them decides.
        const typo = inputRowsProblem() || tooLargeProblem();
        if (typo) return void tell(typo);
        // These waits come before the form is read. After them only the questions wait,
        // and stopIfChanged() makes sure that the form is still what they were about.
        // Offline build: no network to fetch from. missingPrevTxProblem() below
        // refuses the coins that cannot do without.
        if (!window.__OFFLINE_BUILD__) {
          if (!backendDecided()) {
            showProgress('Looking for your node…');
            const silent = await serverReady(true).then(() => null, e => e);
            if (pageSession !== session) return;
            if (silent) return void tell(`Nothing was created.\n\n${silent.message}`);
          }
          base = currentBase();
          left = await fetchAllNonWitnessUtxos((checked, total, stalled) => showProgress(
            stalled ? `${serverName(base)}: no answer, retrying…` : `Checking coins: ${checked.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`), base).catch(() => true);  // then not all were asked for
          if (pageSession !== session) return;
        }
        await refreshTipHeightIfStale();
        if (pageSession !== session) return;
        const coins = document.querySelectorAll('#utxoContainer [data-utxo]').length;  // for the label only
        const showBusy = () => {
          if (coins > BUSY_LABEL_COINS) showProgress(allUtxosHaveWif() ? signingLabel(coins) : 'Creating…', allUtxosHaveWif() ? coins : 0);
        };
        if (coins > BUSY_LABEL_COINS) {
          showBusy();
          await afterPaint();
          if (pageSession !== session) return;
        }
        // Then the lookups above stopped, see fetchPrevTxs().
        if (!window.__OFFLINE_BUILD__ && (left || !base || currentBase() !== base)) {
          return void tell('Nothing was created.\n\nThe server under Backend changed meanwhile. Click again to go on.');
        }

        // From here the form is read once, and only what was read here is signed. Its problems
        // are worked out before the first question. All questions come before any key is used.
        const inputsProblem = inputRowsProblem() || tooLargeProblem();
        if (inputsProblem) return void tell(inputsProblem);
        const utxos = gatherInputs();
        const before = pageState('create'), nothing = 'Nothing was created or signed';
        // True when every question got a yes and the page is still as it was read.
        const agreed = async (texts) => {
          showProgress('');  // nothing happens meanwhile
          const yes = signHere ? 'Sign anyway' : 'Create anyway';
          if (!(await askAll(texts.map(text => [text, yes, 'Go back']), before, nothing))) return false;
          showBusy();
          await afterPaint();  // the dialog is gone before signing freezes the page
          return !stopIfChanged(before, nothing);
        };
        const signHere = allUtxosHaveWif();
        // The rule: every input needs either its private key (WIF) or complete
        // key origin (fingerprint + full path + pubkey, what an xpub fetch
        // gives). Without one of those a hardware wallet has nothing to
        // recognise the input by, and in the field that ended as a P2WPKH
        // input spent with a legacy scriptSig. Only an explicit claim that a
        // software wallet (which matches by address) will sign lets it through.
        // Not a path any wallet can have: blocked even when a WIF or a
        // software wallet signs, rather than quietly left out of the PSBT.
        const tooBig = utxos.filter(u => hasPathNumberTooBig(u.derivationPath));
        if (tooBig.length > 0) {
          tell('Cannot create the PSBT: every number in a derivation path must be below 2147483648.\n\n' +
            tooBig.map(u => `  ${u.txid}:${u.vout}  ${u.derivationPath}`).join('\n') +
            '\n\nCorrect the path under "Hardware wallet details" on these inputs, or clear it.');
          return;
        }
        const noKey = inputsMissingKeyOrigin(utxos);
        if (noKey.length > 0 && !document.getElementById('softwareSignerOverride').checked) {
          tell(missingKeyOriginMessage(noKey));
          return;
        }
        const questions = [];
        const goAhead = '\n\nGo ahead anyway?';
        // An account-level path (m/84'/0'/0') is not the key's path; the device
        // derives a different key there and cannot sign.
        const accountPath = utxos.filter(u => u.pubkey && u.derivationPath && looksLikeAccountPath(u.derivationPath));
        if (accountPath.length > 0) {
          const list = accountPath.map(u => `  ${u.txid}:${u.vout}  ${u.derivationPath}`).join('\n');
          questions.push(
            `${plural(accountPath.length, 'input')} ${accountPath.length === 1 ? 'uses' : 'use'} an account-level derivation path:\n\n${list}\n\n` +
            `The key for an address lives below the account, usually at .../0/N (receive) or ` +
            `.../1/N (change). Sparrow's "Copy output descriptor" shows the full path in brackets, ` +
            `e.g. [xfp/84h/0h/0h/0/5]. With the account path the device derives a different key ` +
            `and cannot sign.${goAhead}`);
        }

        // A typed amount, script or output index can contradict the previous
        // transaction just fetched.
        const rowsErr = checkPrevoutsAgree();
        if (rowsErr) throw new Error(rowsErr);
        const noPrevTx = missingPrevTxProblem(utxos);
        if (noPrevTx) return void tell(noPrevTx);
        const unchecked = prevTxQuestion(utxos);
        if (unchecked) questions.push(unchecked);

        const feeRateVal = parseFloat(document.getElementById('feeRate').value);
        if (!feeRateVal || feeRateVal <= 0) return void tell('Enter a fee rate under "Network fee".');

        recalcWipeOutput();
        const outputsProblem = outputRowsProblem();
        if (outputsProblem) return void tell(outputsProblem);
        const outputs = gatherOutputs();

        const net = getSelectedNetwork();

        // Validate output totals
        const totalIn  = utxos.reduce((s, u) => s + u.value, 0);
        const totalOut = outputs.reduce((s, o) => s + o.value, 0);
        const fee = totalIn - totalOut;
        if (fee < 0) return void tell('Outputs exceed inputs! Reduce output amounts.');
        questions.push(...costlyAmountQuestions(totalIn, fee).map(question => question + goAhead));

        const lt = validateLocktime();
        if (lt.error) return void tell(lt.error);
        if (locktimeIsFuture(lt.value)) {
          const when = lt.value < LOCKTIME_THRESHOLD
            ? `block ${lt.value} (current height ${tipHeight})`
            : new Date(lt.value * 1000).toLocaleString();
          questions.push(`Lock time is in the future: the transaction cannot be broadcast until ${when}.${goAhead}`);
        }

        if (questions.length && !(await agreed(questions))) return;

        const psbt = createPsbtFromInputs(utxos, outputs, 0, '', lt.value);
        const prevoutErr = checkPrevoutsAgree(psbt);
        if (prevoutErr) throw new Error(prevoutErr);
        if (!signHere) {  // else no device sees it
          const bytes = psbt.toBuffer().length;
          if (bytes > COLDCARD_MAX_PSBT && !(await agreed([
            `A Coldcard will refuse this file. The PSBT is ${(bytes / 1048576).toFixed(1)} MB, and a Coldcard accepts at most 2 MB.\n\n` +
            'Every legacy or nested SegWit coin carries its whole previous transaction. Fewer of those coins per ' +
            'transaction make the file smaller. Software wallets can still sign it.\n\n' +
            'Go back and put fewer of those coins in this transaction, or go ahead anyway.']))) return;
        }
        // No more waits: what follows is signed exactly as it was read and asked about.
        document.getElementById('feeCalc').textContent = `Transaction fee: ${fee.toLocaleString('en-US')} sats`;

        kept = true;
        endRemovalUndo(true);  // not earlier: a Create that is refused leaves the offer
        lastPsbt = psbt;
        freezeIntentFromPsbt(psbt);
        createdForm = formState(utxos, outputs, lt);

        // WIF inline signing mode
        if (signHere) {
          // Sign each input with its WIF. Failures are collected rather than
          // swallowed: a silent skip here used to surface only as an opaque
          // "Can not finalize input" from finalizeAllInputs().
          const signFailures = [];
          for (let i = 0; i < utxos.length; i++) {
            try {
              countingFromOne(() => signInputWithWif(psbt, i, utxos[i].wif, net));
            } catch (e) {
              signFailures.push(`Input #${i + 1} (${utxos[i].txid}:${utxos[i].vout}): ${e.message}`);
            }
          }
          if (signFailures.length) {
            throw new Error('Could not sign:\n' + signFailures.join('\n'));
          }

          countingFromOne(() => psbt.finalizeAllInputs());
          const signedHex = psbt.extractTransaction().toHex();
          const signedErr = checkFinalTx(signedHex, psbt);  // self-check
          if (signedErr) throw new Error(signedErr);
          const intentCheck = assertMatchesIntent(signedHex);
          if (!intentCheck.ok) {
            throw new Error(intentCheck.error);
          }
          finalPsbt = psbt;
          finalTxHex = signedHex;
          // Keep WIFs until broadcast/reset/row-remove so the user can adjust
          // fee and re-sign; UI checkmarks stay consistent via WeakMap.

          document.getElementById('psbtResult').style.display = 'none';
          hidePsbtQr();  // it showed the earlier PSBT
          document.getElementById('wifSignResult').style.display = '';
          document.getElementById('wifSignedTxHex').textContent = finalTxHex;
          document.getElementById('combinedResult').innerText = '';  // an earlier transaction
          renderFinalPreview();

          // Jump to broadcast. The late answer to an earlier send may have hidden
          // the section while this Create was waiting.
          document.getElementById('combineSection').style.display = 'none';
          document.getElementById('broadcastSection').style.display = '';
          setStep(2);
          showCard('cardBroadcast');
          finalTransactionShown();
          return;
        }

        // Mixed WIF + HW wallet: do NOT pre-sign WIF inputs here.
        // If we pre-sign, the Coldcard Q sees all inputs as signed,
        // auto-finalizes the transaction, and its finalization puts
        // scriptSig on segwit WIF inputs (P2PKH bug). Instead, leave
        // WIF inputs unsigned so the Coldcard returns a PSBT (not a
        // raw tx). WIF inputs are signed in the Combine & Finalize step.
        if (someUtxosHaveWif()) {
          console.log('[PSBT] Mixed mode: WIF inputs left unsigned for HW wallet signing');
        }
        document.getElementById('psbtHex').textContent = Buffer.from(psbt.toBuffer()).toString('hex');
        hidePsbtQr();
        document.getElementById('wifSignResult').style.display = 'none';
        forgetSentTransaction();
        // Hidden while every coin had its key; a broadcast drops the keys without
        // updateStepLayout(), which would hide the TXID.
        document.getElementById('combineSection').style.display = '';
        // Show the result before the preview iframe work so a decoder/preview
        // failure cannot leave a successful PSBT invisible to the user.
        document.getElementById('psbtResult').style.display = '';
        try {
          renderTxPreview('psbtPreview', document.getElementById('psbtHex').textContent);
        } catch (previewErr) {
          console.warn('Transaction preview failed:', previewErr);
          const box = document.getElementById('psbtPreview');
          if (box) {
            box.innerHTML = '';
            const err = document.createElement('div');
            err.className = 'preview-error';
            err.style.cssText = 'color:#e74c3c;padding:0.75rem;border:1px solid rgba(231,76,60,0.4);border-radius:6px;';
            err.textContent = 'The review of what will be sent could not be shown: ' + (previewErr.message || previewErr);
            box.appendChild(err);
          } else {
            tell('The review of what will be sent could not be shown: ' + (previewErr.message || previewErr));
          }
        }
      } catch (e) {
        if (kept) {
          // Drop the failed PSBT and its intent. An earlier unsent transaction
          // goes too, with all that shows it: its own intent is already gone, so
          // Broadcast could no longer check it. One that was sent stays.
          lastPsbt = null;
          if (!broadcastConfirmed()) dropFinalTransaction();
          clearIntent();
          hidePsbtResult();
          if (signsAddedFile()) updateStepLayout();  // step 2 takes a file again
        }
        tell('Error creating the transaction: ' + e.message);
      }
    }

    // Navigation: Next to Broadcast step
    document.getElementById('nextToSign').addEventListener('click', () => {
      setStep(2);
      showCard('cardBroadcast');
    });

    // Navigation: Back to Create
    document.getElementById('backToCreate').addEventListener('click', () => {
      setStep(1);
      showCard('cardCreate');
    });

    // Navigation: Next to Broadcast (from inline WIF sign result)
    document.getElementById('nextToBroadcast').addEventListener('click', () => {
      setStep(2);
      showCard('cardBroadcast');
    });

    // Clickable step circles
    document.querySelectorAll('.step-indicator .step').forEach(el => {
      el.addEventListener('click', async () => {
        const stepNum = parseInt(el.getAttribute('data-step'));
        if (asking) return;
        if (stepNum === 1) {
          const before = pageState('clear'), nothing = 'Nothing was cleared';
          const question = ['Clear the page and start again? Any unsaved progress will be lost.', 'Clear and start again', 'Stay here'];
          if (await askAll([question], before, nothing) && !stopIfChanged(before, nothing)) resetAll();
        } else if (stepNum === 2) {
          setStep(2);
          showCard('cardBroadcast');
        }
      });
    });


    // File input: add to accumulator on selection
    document.getElementById('psbtFiles').addEventListener('change', async (e) => {
      const files = e.target.files;
      const session = pageSession;
      for (const file of files) {
        const buffer = await file.arrayBuffer();
        if (pageSession !== session) break;  // chosen for a page that was reset
        addPsbtToList(file.name, 'file', new Uint8Array(buffer));
      }
      e.target.value = '';
    });

    // QR scanner buttons (PSBT scanner in Sign/Combine step)
    document.getElementById('scanQrBtn').addEventListener('click', () => {
      if (scannerStream) {
        stopQrScanner();
      } else {
        startQrScanner();
      }
    });
    document.getElementById('cancelScanBtn').addEventListener('click', stopQrScanner);

    // Fetch QR scanner button (Step 1: scan address/WIF/xpub)
    document.getElementById('fetchScanQrBtn').addEventListener('click', () => {
      if (fetchScannerStream) {
        stopFetchQrScanner();
      } else {
        startFetchQrScanner();
      }
    });
    document.getElementById('cancelFetchScanBtn').addEventListener('click', stopFetchQrScanner);

    // Combine & Finalize: read from accumulator
    document.getElementById('combinePsbt').onclick = async () => {
      if ((combining && combining.session === pageSession) || asking) return;
      if (psbtAccumulator.length) endRemovalUndo();  // the note too: the uploaded PSBT can spend the removed coins
      const mine = combining = { session: pageSession, progress: '' };
      updateCombineButton();
      try {
        await combineAndFinalize((text, signing, checking) => {
          Object.assign(mine, { progress: text, signing, checking });
          updateCombineButton();
        });
      } finally {
        if (combining === mine) combining = null;
        updateCombineButton();
      }
    };

    // How many inputs of the added files are signed. For the button's label only: it is read before a wait.
    function countSignedInputs() {
      const signed = new Set();
      try {
        for (const item of psbtAccumulator) {
          bitcoin.Psbt.fromBuffer(item.data).data.inputs.forEach((inp, i) => { if (isInputSigned(inp)) signed.add(i); });
        }
      } catch (e) { /* Combine reads the files again and says what is wrong */ }
      return signed.size;
    }

    // It waits for the paint before anything is read, and for its question. After that
    // stopIfChanged() makes sure that what was asked about is what gets signed.
    async function combineAndFinalize(showProgress) {
      const session = pageSession;
      const rows = Array.from(document.querySelectorAll('#utxoContainer [data-utxo]'));
      const keys = rows.filter(row => !!getRowWif(row)).length;
      const signs = psbtAccumulator.length > 0 && keys > 0 && rows.length > BUSY_LABEL_COINS;
      const checks = signs ? 0 : countSignedInputs();
      const busy = signs ? [signingLabel(keys), keys]
        : checks > BUSY_LABEL_COINS ? [`Checking ${checks.toLocaleString('en-US')} signatures…`, 0, checks] : null;
      if (busy) {
        showProgress(...busy);
        await afterPaint();
        if (pageSession !== session) return;
      }
      if (psbtAccumulator.length === 0) {  // after the wait: a file can be removed meanwhile
        return void tell(signsAddedFile() ? 'Add the file (PSBT) from the online page first, or go back to step 1.' : 'Add a signed file or scan a QR code first.');
      }

      const psbtArray = [];
      const network = getSelectedNetwork();
      try {
        for (const item of psbtAccumulator) {
          const psbt = bitcoin.Psbt.fromBuffer(item.data, { network });
          psbtArray.push(psbt);
        }
      } catch (e) {
        return void tell("Error parsing PSBT: " + e.message);
      }

      try {
        // Each upload is checked on its own first: combine() keeps only one of
        // two conflicting signatures, which could hide a bad one.
        for (const psbt of psbtArray) {
          const uploadErr = checkPsbtFinalizedInputs(psbt) || checkPsbtSighashes(psbt);
          if (uploadErr) throw new Error(uploadErr);
        }
        // All uploads together: combine() also keeps only one of two amounts.
        const uploadsErr = checkPrevoutsAgree(...psbtArray);
        if (uploadsErr) throw new Error(uploadsErr);
        const combined = psbtArray[0];
        for (let i = 1; i < psbtArray.length; i++) {
          combined.combine(psbtArray[i]);
        }
        const combinedErr = checkPsbtFinalizedInputs(combined) || checkPsbtSighashes(combined) || checkPrevoutsAgree(combined);
        if (combinedErr) throw new Error(combinedErr);

        // H4: verify the combined PSBT against Create intent BEFORE any WIF
        // signing, so a substituted PSBT cannot trigger local key use.
        if (intentSnapshot) {
          const intentCheck = assertMatchesIntent(combined);
          if (!intentCheck.ok) throw new Error(intentCheck.error);
        }
        const finalizedErr = checkFinalizedInputs(combined);
        if (finalizedErr) throw new Error(finalizedErr);
        const signers = gatherInputs().filter(u => u.wif);  // read before the question, used after it
        // All keys are here and nobody signs later: an input without one could never be finalized.
        if (signsAddedFile()) {
          const here = new Set(signers.map(u => `${u.txid}:${u.vout}`));
          const extra = combined.txInputs.map(txIn => `${Buffer.from(txIn.hash).reverse().toString('hex')}:${txIn.index}`)
            .filter((outpoint, i) => !here.has(outpoint) && !isInputSigned(combined.data.inputs[i]));
          if (extra.length) {
            const one = extra.length === 1;
            return void tell(`The file spends ${plural(extra.length, 'coin')} that ${one ? 'is' : 'are'} not in step 1:${extra.slice(0, 3).map(outpoint => `\n${outpoint}`).join('')}` +
              (extra.length > 3 ? `\nand ${(extra.length - 3).toLocaleString('en-US')} more` : '') + '\n\n' +
              `Nothing was signed. Add ${one ? 'it with its private key' : 'them with their private keys'}, or make the file again without ${one ? 'it' : 'them'}.`);
          }
        }
        // Ask now, before any key on this page signs it. The second question is for one
        // that was not built here.
        const outs = outsFromPsbtOrTx(combined);
        const question = intentSnapshot ? formChangedQuestion(outs) : foreignTxQuestion(outs, foreignPsbtTotals(combined));
        if (question) {
          const before = pageState(), nothing = 'Nothing was combined or signed';
          showProgress('');  // nothing happens meanwhile
          const answer = await askAll([[question, `${signers.length ? 'Sign' : 'Finalize'} this transaction`, 'Go back']], before, nothing);
          if (answer === false && !intentSnapshot) throw new Error('Combine cancelled: destinations/amounts were not confirmed.');
          if (!answer) return;
          if (busy) showProgress(...busy);
          await afterPaint();  // the dialog is gone before signing freezes the page
          if (stopIfChanged(before, nothing)) return;
          // A previous transaction can have arrived meanwhile and contradict an amount.
          const lateErr = checkPrevoutsAgree(combined);
          if (lateErr) throw new Error(lateErr);
        }
        // No more waits from here.

        // Sign any WIF inputs that were left unsigned for the HW wallet flow.
        // Match rows to PSBT inputs by txid:vout, NOT by position: a hardware
        // wallet may return inputs in a different order, and rows can be added
        // or removed between Create and Combine. Signing by index then applies
        // a key to the wrong input.
        const wifByOutpoint = new Map();
        signers.forEach(({ txid, vout, wif }) => {
          // Without a valid output index the row matches no input: reported below.
          wifByOutpoint.set(`${txid}:${Number.isInteger(vout) ? vout : '(invalid output index)'}`, wif);
        });

        let wifSigned = 0;
        let wifAlreadySigned = 0;
        const signFailures = [];
        const matched = new Set();
        combined.txInputs.forEach((txIn, i) => {
          // txIn.hash is internal byte order; reverse it to get the txid
          const txid = Buffer.from(txIn.hash).reverse().toString('hex');
          const outpoint = `${txid}:${txIn.index}`;
          const wifVal = wifByOutpoint.get(outpoint);
          if (!wifVal) return;
          matched.add(outpoint);
          // The uploaded PSBT may already carry this input's signature -- the
          // user signed it externally (tools/sign-psbt.py, another wallet) or
          // is re-uploading a fully signed file. Signing again makes bip174
          // throw "duplicate data", which would reject a finalizable PSBT.
          if (isInputSigned(combined.data.inputs[i])) {
            wifAlreadySigned++;
            return;
          }
          try {
            countingFromOne(() => signInputWithWif(combined, i, wifVal, network));
            wifSigned++;
          } catch (e) {
            signFailures.push(`Input #${i + 1} (${txid}:${txIn.index}): ${e.message}`);
          }
        });
        if (signFailures.length) {
          throw new Error(`Could not sign ${plural(signFailures.length, 'WIF input')}:\n` + signFailures.join('\n'));
        }
        // A WIF row whose outpoint is not in the uploaded PSBT (row edited
        // after Create, or a PSBT for a different input set) would otherwise
        // be skipped silently and fail later as an unexplained
        // "Can not finalize input #N".
        const unmatched = [...wifByOutpoint.keys()].filter(k => !matched.has(k));
        if (unmatched.length) {
          const addedFile = signsAddedFile() ? 'file' : 'signed file';
          throw new Error(
            `${plural(unmatched.length, 'WIF input')} in step 1 ${unmatched.length === 1 ? 'is' : 'are'} not in the ` +
            `${addedFile}, so ${unmatched.length === 1 ? 'it' : 'they'} cannot be signed:\n  ${unmatched.join('\n  ')}\n` +
            `Add the ${addedFile} that contains ${unmatched.length === 1 ? 'this input, or remove it' : 'these inputs, or remove them'}.`);
        }
        if (wifSigned > 0 || wifAlreadySigned > 0) {
          console.log(`[Combine] Signed ${wifSigned} WIF input(s) before finalizing` +
            (wifAlreadySigned ? `, ${wifAlreadySigned} already signed` : ''));
        }

        const preErr = checkPsbtFinalizedInputs(combined);
        if (preErr) throw new Error(preErr);
        finalizeRemainingInputs(combined);
        const extractedHex = combined.extractTransaction().toHex();
        const postErr = checkFinalTx(extractedHex, combined);
        if (postErr) throw new Error(postErr);
        // Re-check after finalize (signatures must not change structure).
        if (intentSnapshot) {
          const intentCheck = assertMatchesIntent(extractedHex);
          if (!intentCheck.ok) throw new Error(intentCheck.error);
        }
        finalPsbt = combined;
        finalTxHex = extractedHex;
        document.getElementById('combinedResult').innerText = finalTxHex;
        renderFinalPreview();
        psbtAccumulator.length = 0;
        renderPsbtList();
        // Show broadcast section (already on the broadcast card)
        document.getElementById('broadcastSection').style.display = '';
        finalTransactionShown();
      } catch (e) {
        tell("Error combining the signatures: " + e.message);
      }
    }

    // The public explorer's page for a transaction, or null: a user of a private
    // node must not be sent there, and regtest is not on it.
    function explorerTxUrl(txid) {
      const net = document.getElementById('network').value;
      if (window.__OFFLINE_BUILD__ || serverMode || !serverKnown || getBackendOverride(net)) return null;
      return net === 'mainnet' ? `https://mempool.space/tx/${txid}`
        : net === 'testnet' ? `https://mempool.space/testnet4/tx/${txid}` : null;
    }

    const BROADCAST_TIMEOUT_MS = 120000;  // then the outcome is unknown and it can be sent again
    document.getElementById('broadcastTx').onclick = async (event) => {
      if (clickedTooEarly(event) || asking || sends.has(finalTxHex)) return;
      if (!finalTxHex) return void tell("No finalized transaction available");
      // Another tab changed the Backend, and the button does not say so yet.
      if (broadcastDestination() !== destinationShown) return updateBroadcastButton();
      // This click only asks the server again. Once it is known where the button sends
      // to, the button says so and waits for a click of its own.
      if (!backendDecided()) {
        const session = pageSession;
        if (!serverSilent) return;
        await serverReady(true).catch(() => {});
        if (!backendDecided() && pageSession === session) {
          tell("Not sent: this page's own server did not answer, so this click sent nothing.\n\n" +
            'Ask again, or enter a server under Backend. You can also download the transaction and send it ' +
            'another way. Reloading the page may help too, but it removes this transaction, so download it first.');
        }
        return;
      }
      const witErr = checkFinalTx(finalTxHex, finalPsbt);
      if (witErr) return void tell('Not sending:\n\n' + witErr);
      let question;
      // Final H4 guard: never broadcast a substituted final tx.
      if (intentSnapshot) {
        const intentCheck = assertMatchesIntent(finalTxHex);
        if (!intentCheck.ok) {
          return void tell('Not sending:\n\n' + intentCheck.error);
        }
        question = formChangedQuestion(outsFromPsbtOrTx(finalTxHex));
      } else {
        let outs = null;
        try { outs = outsFromPsbtOrTx(finalTxHex); } catch { outs = null; }
        if (!outs) {
          return void tell('Not sending: could not decode the finalized transaction.');
        }
        question = foreignTxQuestion(outs);
      }
      if (question) {
        // The page must also still send to the same place.
        const before = pageState(), nothing = 'Not sent';  // an earlier send may have an unknown outcome
        const agreed = await askAll([[question, 'Send this transaction', 'Go back']], before, nothing) && !stopIfChanged(before, nothing);
        if (!agreed) return updateBroadcastButton();  // another tab may have changed the Backend meanwhile
      }

      if (window.__OFFLINE_BUILD__) {
        document.getElementById('broadcastResult').innerText =
          'Offline build: this device has no network access to send with.\n\n' +
          'Move the transaction to an online device with the Download button or the QR code ' +
          'above, then send it from there (mempool.space, Bitcoin Core, or any node).';
        return;
      }

      const broadcastUrl = getMempoolBaseUrl() + '/tx';
      // A reset or network switch does not stop the POST. Its late answer must
      // not touch the new page (rows, keys, intent, result), but money may have
      // moved, so the outcome is still told, in a dialog only.
      // The same goes for a Create (or Combine) meanwhile: the keys and the intent
      // may then belong to the new transaction, even if this one is still shown.
      const session = pageSession;
      const sentHex = finalTxHex, sentIntent = intentSnapshot;
      // With the coins that Undo can still put back: they may be in this transaction.
      const sentRows = [...document.querySelectorAll('#utxoContainer [data-utxo]'), ...(removal ? removal.rows : [])];
      const stillShown = () => pageSession === session && finalTxHex === sentHex && !creating && !combining &&
        (intentSnapshot === sentIntent || !intentSnapshot);  // null: this one was already reported sent
      const sentTxid = bitcoin.Transaction.fromHex(sentHex).getId();
      const tellLate = (outcome) => tell(`TXID:\n${sentTxid}\n\nThe transaction you sent ` +
        `${pageSession !== session ? 'before the page was reset or the network changed' : 'earlier'} ${outcome}`);
      const unknownOutcome = (reason) =>
        'may or may not have been broadcast: its outcome is unknown. ' +
        `Look up its TXID before spending the same coins again.\n\n${reason}`;
      // The TXID of a confirmed send stays, whatever a second click is answered.
      const sentBefore = () => broadcastConfirmed() &&
        document.getElementById('broadcastResult').textContent.toLowerCase().includes(sentTxid);
      // Where it was sent, and where the page points now: a link only if both are public.
      const explorer = explorerTxUrl(sentTxid);
      const ownServer = serverName() !== 'mempool.space';
      const putResult = (message) => {
        const line = document.getElementById('broadcastResult');
        line.innerText = message;
        // The TXID on its own line becomes a link; the text of the result stays the same.
        pageWork(() => {
          const id = [...line.childNodes].find(n => n.nodeType === Node.TEXT_NODE && n.data === sentTxid);
          if (!id || !explorer || explorerTxUrl(sentTxid) !== explorer) return;
          const link = document.createElement('a');
          link.href = explorer;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = sentTxid;
          id.replaceWith(link);
        });
      };
      const showResult = (message) => {
        if (!sentBefore()) putResult(message);
      };
      const tellNotSent = (message) => tell(message +
        (sentBefore() ? '\n\nAn earlier attempt was accepted, so its TXID stays on the page.' : ''));
      const tellUnknown = (message, reason) => {
        showResult(`TXID:\n${sentTxid}\n\nThis transaction ${unknownOutcome(reason)}`);
        tell(!sentBefore() ? message : 'This transaction was already sent; its TXID stays on the page. ' +
          `Sending it again got no clear answer.\n\n${reason}`);
      };
      // Page work around a send. An error in it says nothing about the send.
      const pageWork = (work) => {
        try { work(); } catch (e) { console.error('[Broadcast] page update failed:', e.name); }
      };

      // One POST at a time for a transaction: the node rejects a second one, and
      // that answer would replace the TXID. Released before the outcome is told.
      const post = async () => {
        sends.add(sentHex);
        sentTxids.set(sentTxid, (sentTxids.get(sentTxid) || 0) + 1);
        pageWork(updateBroadcastButton);
        try {
          const response = await fetch(broadcastUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain' },
            body: sentHex,
            signal: AbortSignal.timeout(BROADCAST_TIMEOUT_MS),
          });
          return { status: response.status, ok: response.ok, body: (await response.text()).trim() };
        } catch (error) {
          return { error };
        } finally {
          sends.delete(sentHex);
          // A double-click can outlast a fast answer, so that is shown first too.
          pageWork(() => { if (finalTxHex === sentHex) finalTransactionShown(); });
        }
      };

      const { error, status, ok, body } = await post();
      // Another POST of the same TXID may have reached a node: an earlier one, or one
      // sent while this one waited (the same coins, signed again).
      const triedBefore = sentTxids.get(sentTxid) > 1;
      const sentText = "Broadcasted TXID:\n" + sentTxid;
      let confirmed = false;  // the node answered with our TXID
      try {
        if (error) {
          const timedOut = error.name === 'TimeoutError';
          const reason = timedOut ? 'No answer within 2 minutes.' : `The request failed: ${error.message}`;
          if (!stillShown()) return tellLate(unknownOutcome(reason));
          return tellUnknown((timedOut ? 'No answer within 2 minutes: the outcome is unknown.' : `Broadcast may have failed: ${error.message}`) +
            '\n\nLook up the TXID first, or press "Send now" again. Sending the same transaction twice cannot pay twice: ' +
            `if the first attempt worked, the node returns the TXID or says that it already has the transaction.\n\nTXID:\n${sentTxid}`, reason);
        }

        const isTxid = /^[0-9a-fA-F]{64}$/.test(body);
        // Both ends of a long answer: the reason can be at the end, after what was sent.
        const said = body.length > 300 ? `${body.slice(0, 150)} … ${body.slice(-150)}` : body;
        // Bitcoin Core's words for a transaction in its mempool or in a block, or for one
        // with the same TXID and another signature (same-nonwitness-data). Not a
        // conflict or a missing input: then another transaction may have spent the coins.
        const known = !isTxid &&
          /txn-already-known|txn-already-in-mempool|txn-same-nonwitness-data-in-mempool|already in block ?chain|outputs already in utxo set/i.test(body);
        // A server or gateway that did not take the request: no node has judged the transaction.
        const refused = status === 429 || status === 413;
        if (refused) sentTxids.set(sentTxid, sentTxids.get(sentTxid) - 1);
        const mayBeOut = 'An earlier attempt may have gone through. Look up this TXID before you try again.';
        // Not accepted, but after an unknown outcome it can mean that the first
        // attempt worked and was mined. The node cannot tell the two apart.
        const spent = !refused && /missing-?or-?spent|missing or spent|missing[- ]inputs/i.test(body)
          ? 'the node says that these coins are already spent, or it does not know them. ' + (triedBefore ? mayBeOut
            : 'Another transaction may have spent them, or this one was already sent. Look up this TXID before you try again.') : '';
        const refusal = `the server refused the request (HTTP ${status}). ` + (status === 429
          ? 'It gets too many requests: wait a few minutes before you try again.' : `The transaction is too large for it. ${ownServer ? 'Raise the upload limit of your server' : 'Use your own node under Backend'}, or sweep fewer coins at once.`);
        // Answers that leave open whether our transaction was sent. A 5xx or a 408 can
        // come from a gateway after the node got it. The TXID is fixed by what was sent,
        // so with another one the answer is not about our transaction.
        const open = known ? '' : status >= 500 || status === 408 ? `The server answered with an error (HTTP ${status}): ${said}`
          : ok && !isTxid ? `The node did not return a TXID. It said: ${said}`
          : ok && body.toLowerCase() !== sentTxid ? `The node answered with the TXID of another transaction: ${body}` : '';

        if (!stillShown()) {
          if (known) return tellLate(`is already known to the node.\n\nThe node said: ${said}`);
          if (open) return tellLate(unknownOutcome(open));
          if (refused) return tellLate(`was not sent: ${refusal}${triedBefore ? ` ${mayBeOut}` : ''}\n\nThe server said: ${said}`);
          if (spent) return tellLate(`was not accepted: ${spent}\n\nThe node said (HTTP ${status}): ${said}`);
          if (!ok) return tellLate(`was REJECTED (HTTP ${status}):\n\n${said}`);
          confirmed = true;
          pageWork(() => { if (pageSession === session) endRemovalUndo(); });
          // A new PSBT leaves this one on the Broadcast card, as if unsent.
          pageWork(() => {
            if (pageSession === session && finalTxHex === sentHex) {
              dropFinalTransaction();
              document.getElementById('broadcastSection').style.display = 'none';
            }
          });
          return tellLate('was broadcast.');
        }

        // No TXID came back, so this is not a confirmed send: keys and intent stay.
        if (known) {
          const msg = `The node already has this transaction.\n\nTXID:\n${sentTxid}`;
          if (sentBefore()) return void tell(msg);
          const more = `${msg}\n\nLook it up to be sure. Private keys you entered stay on this page until you reset or close it.` +
            `\n\nThe node said: ${said}`;
          showResult(more);
          return void tell(more);
        }

        // The keys and the intent stay.
        if (open) return tellUnknown(`TXID:\n${sentTxid}\n\nThis transaction ${unknownOutcome(open)}`, open);

        // A rejected broadcast still returns a body -- mempool.space answers
        // HTTP 400 with the node's error string ("min relay fee not met",
        // "bad-txns-inputs-missingorspent", ...). Printing that as a TXID
        // reports failure as success, so check the status AND the shape of
        // the body: a real result is exactly 64 hex characters (`open` above).
        if (!ok) {
          const plain = refused ? `Not sent: ${refusal}${triedBefore ? ` ${mayBeOut}\n\nTXID:\n${sentTxid}` : ''}\n\nThe server said: ${said}`
            : spent && `Not accepted: ${spent}\n\nTXID:\n${sentTxid}\n\nThe node said (HTTP ${status}): ${said}`;
          showResult(plain || `Broadcast REJECTED (HTTP ${status}):\n${said}`);
          return void tellNotSent(plain || `Broadcast rejected by the node (HTTP ${status}):\n\n${said}`);
        }

        // Drop keys only after a successful broadcast. Rows added since keep theirs.
        // All keys before anything that only updates the page.
        confirmed = true;
        sentRows.forEach(clearRowWif);
        pageWork(() => endRemovalUndo());
        clearIntent();
        sentRows.forEach(row => pageWork(() => syncWifUi(row)));
        pageWork(updateCreateButton);
        putResult(sentText);  // last: an error here ends the work
      } catch (e) {
        // The answer could not be shown. The transaction may be out, so never end in
        // silence. No key is dropped here, and the alert does not depend on the page.
        pageWork(() => { confirmed = confirmed || sentBefore(); });
        const outcome = confirmed ? 'was broadcast, but the page failed to show it.'
          : unknownOutcome('The page failed while it handled the answer.');
        const message = `TXID:\n${sentTxid}\n\nThis transaction ${outcome}`;
        pageWork(() => { if (stillShown()) showResult(confirmed ? sentText : message); });
        tell(message);
        console.error('[Broadcast] handling the answer failed:', e && e.name);
      }
    };

    document.getElementById('downloadFinalPsbt').onclick = async () => {
      if (asking) return;
      if (!finalTxHex) {
        tell("No finalized transaction available");
        return;
      }
      if (!(await mayUseFinalTx(finalTxFormQuestion(), 'Download', 'Nothing was downloaded'))) return;
      const blob = new Blob([finalTxHex], { type: 'text/plain' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'finalized.txn';
      link.click();
    };

    // Offline hand-off: show the finalized raw transaction as a QR code, the
    // same BBQr/qr_generator pipeline used for the unsigned PSBT (showQrPsbt
    // above), so it can be scanned by an online device to broadcast. Button
    // is only revealed by the offline-init block below; wiring it up
    // unconditionally here is harmless on the online build (never shown).
    document.getElementById('showFinalTxQr').onclick = async () => {
      if (!finalTxHex || asking) return;
      const btn = document.getElementById('showFinalTxQr');
      const qrDiv = document.getElementById('finalTxQrDisplay');

      if (qrDiv.style.display !== 'none') {
        hideFinalTxQr();
        return;
      }

      if (!(await mayUseFinalTx(finalTxFormQuestion(), 'Show', 'The QR code was not shown'))) return;
      const canvas = document.getElementById('finalTxQrCanvas');
      const info = document.getElementById('finalTxQrPartInfo');
      // Blank first, as in drawPsbtQr(): a failure leaves no older code
      hideFinalTxQr();
      info.textContent = '';
      qrDiv.style.display = '';
      btn.textContent = 'Hide QR code';

      let parts, qrMatrices;
      try {
        const raw = Buffer.from(finalTxHex, 'hex');
        // BBQr type 'T' = raw transaction (vs 'P' for PSBT, used above).
        ({ parts } = splitQRs(new Uint8Array(raw), 'T', { encoding: 'Z', maxVersion: 20 }));
        qrMatrices = parts.map(data => QRGenerator.generateQR(data, QRGenerator.EC_L));
      } catch (e) {
        const tooLarge = isTooLargeForBBQr(e);
        info.textContent = `${tooLarge ? 'Too large for BBQr' : 'The QR code could not be made'}. Use Download Transaction.`;
        if (!tooLarge) throw e;
        return;
      }

      if (parts.length === 1) {
        renderQrToCanvas(qrMatrices[0], canvas, 350);
        info.textContent = '';
      } else {
        let idx = 0;
        function showNext() {
          renderQrToCanvas(qrMatrices[idx], canvas, 350);
          info.textContent = `Part ${idx + 1} of ${parts.length}`;
          idx = (idx + 1) % parts.length;
        }
        showNext();
        window._finalQrInterval = setInterval(showNext, 250);
      }
    };

    const addInputButton = document.getElementById('addInputButton');
    addInputButton.addEventListener('click', addInput);
    const addOutputButton = document.getElementById('addOutputButton');
    addOutputButton.addEventListener('click', addOutput);

    // Fee preset buttons
    document.querySelectorAll('.fee-preset').forEach(btn => {
      btn.addEventListener('click', () => {
        const rate = btn.dataset.rate;
        if (rate) {
          document.getElementById('feeRate').value = rate;
          document.querySelectorAll('.fee-preset').forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          updateOutputPercentages();  // the Wipe amount follows the rate
        }
      });
    });
    document.getElementById('refreshFees').addEventListener('click', () => {
      serverReady(true).catch(() => {});  // the Backend line tells
      fetchFeeRates();
    });

    // Backend collapsible toggle
    const backendToggle = document.getElementById('backendToggle');
    const backendBody = document.getElementById('backendBody');
    backendToggle.addEventListener('click', () => {
      const open = backendBody.style.display === 'none';
      backendBody.style.display = open ? '' : 'none';
      document.getElementById('backendChevron').style.transform = open ? '' : 'rotate(-90deg)';
    });
    document.getElementById('backendApply').addEventListener('click', applyBackendOverride);
    document.getElementById('backendResetBtn').addEventListener('click', resetBackendOverride);

    // Fee Rate collapsible toggle
    const feeRateToggle = document.getElementById('feeRateToggle');
    const feeRateBody = document.getElementById('feeRateBody');
    const feeRateSummary = document.getElementById('feeRateSummary');
    const feeRateChevron = document.getElementById('feeRateChevron');
    feeRateToggle.addEventListener('click', () => {
      const isOpen = feeRateBody.style.display !== 'none';
      feeRateBody.style.display = isOpen ? 'none' : '';
      feeRateSummary.style.display = isOpen ? '' : 'none';
      feeRateChevron.style.transform = isOpen ? 'rotate(-90deg)' : '';
    });

    // Tip collapsible toggle
    const tipToggle = document.getElementById('tipToggle');
    const tipBody = document.getElementById('tipBody');
    const tipSummaryEl = document.getElementById('tipSummary');
    const tipChevron = document.getElementById('tipChevron');
    tipToggle.addEventListener('click', () => {
      const isOpen = tipBody.style.display !== 'none';
      tipBody.style.display = isOpen ? 'none' : '';
      tipSummaryEl.style.display = isOpen ? '' : 'none';
      tipChevron.style.transform = isOpen ? 'rotate(-90deg)' : '';
    });

    // Tip preset buttons
    function updateTipSats() {
      recalcTipIfPreset();
      updateOutputPercentages();
    }

    function updateTipSummary() {
      const tipSats = parseInt(document.getElementById('tipSats').value) || 0;
      const totalIn = Array.from(document.querySelectorAll('[data-utxo]'))
        .reduce((s, r) => s + (+r.querySelectorAll('input')[2].value || 0), 0);
      if (tipSats > 0) {
        const pct = totalIn > 0 ? (tipSats / totalIn * 100).toFixed(2) : '0.00';
        tipSummaryEl.textContent = `${tipSats} sats | ${pct}%`;
      } else {
        // Before any coin is added the amount is 0, but a selected percentage will apply
        const pct = document.querySelector('.tip-preset.active')?.dataset.pct;
        tipSummaryEl.textContent = Number(pct) > 0 && totalIn === 0 ? `${pct}%` : 'No tip';
      }
    }

    document.querySelectorAll('.tip-preset').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        updateTipSats();
      });
    });
    document.getElementById('tipSats').addEventListener('input', () => {
      document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
      updateTipSummary();
      updateOutputPercentages();
    });

    // ---------------- Lock time (anti-fee-sniping) ----------------
    // Like Bitcoin Core, Electrum and Sparrow, default nLockTime to the
    // current block height so the transaction cannot be included in a block
    // below the tip -- a miner reorging the last block to steal its fees
    // cannot also pull this transaction into the replacement block. Sparrow
    // exposes the same three choices: None / Block / Date.
    // Below 500,000,000 nLockTime is a block height (valid from the NEXT
    // block); at or above it is a UNIX timestamp, enforced against the
    // median time of the last 11 blocks (BIP 113), so a date is typically
    // effective about an hour after wall-clock.
    const LOCKTIME_THRESHOLD = 500000000;
    let tipHeight = null;          // last fetched chain tip, or null
    let tipHeightFetchedAt = 0;    // Date.now() of that fetch
    let tipFetchSeq = 0;           // guards against out-of-order responses
    let locktimeAuto = true;       // block field still tracks the tip

    const locktimeToggle = document.getElementById('locktimeToggle');
    const locktimeBody = document.getElementById('locktimeBody');
    const locktimeSummaryEl = document.getElementById('locktimeSummary');
    const locktimeChevron = document.getElementById('locktimeChevron');
    const locktimeBlockEl = document.getElementById('locktimeBlock');
    const locktimeDateEl = document.getElementById('locktimeDate');
    const locktimeHintEl = document.getElementById('locktimeHint');
    locktimeToggle.addEventListener('click', () => {
      const isOpen = locktimeBody.style.display !== 'none';
      locktimeBody.style.display = isOpen ? 'none' : '';
      locktimeSummaryEl.style.display = isOpen ? '' : 'none';
      locktimeChevron.style.transform = isOpen ? 'rotate(-90deg)' : '';
    });

    function getLocktimeMode() {
      const active = document.querySelector('.locktime-preset.active');
      return active ? active.dataset.mode : 'none';
    }

    function toLocalDatetimeInput(d) {
      const p = n => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
    }

    // Resolves the UI choice to { value } or { error }. value is the
    // nLockTime to put in the transaction (0 = none).
    function validateLocktime() {
      const mode = getLocktimeMode();
      if (mode === 'none') return { value: 0 };
      if (mode === 'block') {
        const raw = locktimeBlockEl.value.trim();
        if (raw === '') {
          return tipHeight === null
            ? { error: 'Lock time: block height unknown (could not fetch the chain tip). Enter one, or choose None.' }
            : { value: tipHeight };
        }
        const h = Number(raw);
        if (!Number.isInteger(h) || h < 0) return { error: 'Lock time: block height must be a non-negative integer.' };
        if (h >= LOCKTIME_THRESHOLD) return { error: `Lock time: block height must be below ${LOCKTIME_THRESHOLD}.` };
        return { value: h };
      }
      // date
      const ms = Date.parse(locktimeDateEl.value);
      if (Number.isNaN(ms)) return { error: 'Lock time: enter a valid date and time.' };
      const ts = Math.floor(ms / 1000);
      if (ts < LOCKTIME_THRESHOLD) return { error: 'Lock time: date must be after 5 Nov 1985.' };
      if (ts > 0xffffffff) return { error: 'Lock time: date must be before 7 Feb 2106.' };
      return { value: ts };
    }

    function getSelectedLocktime() {
      const r = validateLocktime();
      return r.error ? 0 : r.value;
    }

    // True when the chosen lock time is still in the future: the transaction
    // would be rejected as non-final by every node until then.
    function locktimeIsFuture(value) {
      if (!value) return false;
      if (value < LOCKTIME_THRESHOLD) return tipHeight !== null && value > tipHeight;
      return value > Math.floor(Date.now() / 1000);
    }

    function updateLocktimeSummary() {
      const mode = getLocktimeMode();
      const r = validateLocktime();
      const future = !r.error && locktimeIsFuture(r.value) ? ' \u26a0 future' : '';
      if (mode === 'none') {
        locktimeSummaryEl.textContent = 'None';
        locktimeHintEl.textContent = 'No lock time: valid in any block. Forgoes anti-fee-sniping protection.';
      } else if (mode === 'block') {
        locktimeSummaryEl.textContent = r.error ? 'Block: --'
          : `Block ${r.value}${r.value === tipHeight ? ' (current)' : ''}${future}`;
        const offlineNote = (window.__OFFLINE_BUILD__ && tipHeight === null)
          ? ' Offline build: enter the current block height manually, or pick None/Date above.' : '';
        locktimeHintEl.textContent = (tipHeight === null ? 'Current height: unknown. ' : `Current height: ${tipHeight}. `) +
          'Valid from the next block after this height. Default is the current height (anti-fee-sniping).' +
          (future ? ' This height is in the future: the transaction cannot be broadcast until then.' : '') +
          offlineNote;
      } else {
        locktimeSummaryEl.textContent = r.error ? 'Date: --'
          : `Date ${new Date(r.value * 1000).toLocaleString()}${future}`;
        locktimeHintEl.textContent = 'Valid once the median time of the last 11 blocks passes this moment ' +
          '(typically ~1 hour after wall-clock). Not broadcastable until then.';
      }
    }

    function setLocktimeMode(mode) {
      document.querySelectorAll('.locktime-preset').forEach(b => b.classList.toggle('active', b.dataset.mode === mode));
      locktimeBlockEl.style.display = mode === 'block' ? '' : 'none';
      locktimeDateEl.style.display = mode === 'date' ? '' : 'none';
      document.getElementById('refreshLocktime').style.display = mode === 'block' ? '' : 'none';
      if (mode === 'block' && locktimeAuto && tipHeight !== null) locktimeBlockEl.value = tipHeight;
      if (mode === 'date' && !locktimeDateEl.value) locktimeDateEl.value = toLocalDatetimeInput(new Date());
      updateLocktimeSummary();
      hidePsbtResult();
    }

    // Fetches the chain tip height. mempool.space and server.py both answer
    // /blocks/tip/height with a plain integer.
    async function fetchTipHeight({ attempts = 2, timeoutMs = 10000 } = {}) {
      // Offline build: no chain tip to fetch. tipHeight stays null forever,
      // which validateLocktime() already treats as "enter one, or choose
      // None" -- the same error path an unreachable mempool.space produces
      // today, just guaranteed instead of racing a doomed request.
      if (window.__OFFLINE_BUILD__) return tipHeight;
      // Only the most recent request may write the result. The page fires a
      // fetch on load (dropdown still at its default) and again when network
      // detection settles; a slow mainnet response arriving after the fast
      // local regtest one used to stamp a mainnet height onto a regtest tx,
      // which the node rejected as non-final.
      const seq = ++tipFetchSeq;
      await serverReady().catch(() => {});  // detection asks too, then this one is superseded
      let h = null;
      // Two attempts with a generous per-attempt timeout: mempool.space
      // normally answers in ~1s but can stall well past 5s when rate-limited,
      // and an aborted attempt shows in devtools as a "cancelled" request
      // with the height stuck on "unknown".
      for (let attempt = 0; attempt < attempts && h === null; attempt++) {
        if (seq !== tipFetchSeq || !backendDecided()) return tipHeight;  // superseded mid-retry, or the Backend was removed
        try {
          const base = getMempoolBaseUrl();
          const resp = await fetch(`${base}/blocks/tip/height`, { signal: AbortSignal.timeout(timeoutMs) });
          if (!resp.ok) throw new Error(`Tip API error: ${resp.status}`);
          const parsed = parseInt((await resp.text()).trim(), 10);
          if (!Number.isInteger(parsed) || parsed < 0) throw new Error('Bad tip height');
          h = parsed;
        } catch {
          h = null;
        }
      }
      if (seq !== tipFetchSeq) return tipHeight;  // superseded by a newer request
      // A failed refresh KEEPS the last known height: a slightly stale
      // anti-fee-sniping height (still far above any old block) is strictly
      // better than clearing the field and refusing to create. mempool.space
      // rate-limits bursts, so mid-session failures are routine. Height is
      // only "unknown" when no fetch has ever succeeded.
      if (h !== null) {
        tipHeight = h;
        tipHeightFetchedAt = Date.now();
      }
      if (getLocktimeMode() === 'block' && locktimeAuto && tipHeight !== null) {
        locktimeBlockEl.value = tipHeight;
      }
      updateLocktimeSummary();
      return tipHeight;
    }

    // Re-fetch before building when the auto height may be stale. Core reads
    // the height at construction time; a page left open for hours would
    // otherwise stamp a height far below the tip.
    async function refreshTipHeightIfStale(maxAgeMs = 10 * 60 * 1000) {
      if (getLocktimeMode() !== 'block' || !locktimeAuto) return;
      if (tipHeight !== null && Date.now() - tipHeightFetchedAt < maxAgeMs) return;
      // Short budget: this await sits inside the Create click. A failure
      // falls back to the last known height (kept above), so one quick
      // attempt is enough here; the patient retry is for background fetches.
      await fetchTipHeight({ attempts: 1, timeoutMs: 4000 });
    }

    function resetLocktime() {
      locktimeAuto = true;
      locktimeDateEl.value = '';
      setLocktimeMode('block');
      fetchTipHeight();
    }

    document.querySelectorAll('.locktime-preset').forEach(btn => {
      btn.addEventListener('click', () => setLocktimeMode(btn.dataset.mode));
    });
    document.getElementById('refreshLocktime').addEventListener('click', () => {
      locktimeAuto = true;
      serverReady(true).catch(() => {});  // fetchTipHeight() waits for the answer
      fetchTipHeight();
      hidePsbtResult();
    });
    locktimeBlockEl.addEventListener('input', () => {
      locktimeAuto = false;
      updateLocktimeSummary();
      hidePsbtResult();
    });
    locktimeDateEl.addEventListener('input', () => {
      updateLocktimeSummary();
      hidePsbtResult();
    });
    setLocktimeMode('block');

    // Fetch fee rates on load. The chain tip is NOT fetched here: network
    // detection always dispatches a change event when it settles, and the
    // change handler fetches the tip -- a second fetch at load just doubles
    // the burst against mempool.space's rate limiting (and its result would
    // be discarded by the sequence guard anyway).
    fetchFeeRates();
    // Until then the page says that it is looking; a saved Backend is used at once.
    if (!serverKnown) {
      loadBackendForNetwork();
      fetchTipHeight();
    }

    // Fetch UTXOs button
    document.getElementById('fetchUtxosBtn').addEventListener('click', fetchUtxos);
    const isFetchable = text => text.startsWith('[') ? !readKeyWithOrigin(text).error
      : validateBitcoinAddress(text, getSelectedNetwork()) || isExtendedKey(text) || isWif(text);
    // Live-validate the fetch address input
    const fetchAddrInput = document.getElementById('fetchAddress');
    fetchAddrInput.addEventListener('input', () => {
      const val = fetchAddrInput.value.trim();
      if (!val) { colourField(fetchAddrInput, false); return; }
      colourField(fetchAddrInput, isFetchable(val));
    });

    function broadcastLabel() {
      if (window.__OFFLINE_BUILD__) return 'Copy / download & send from an online device';
      const net = document.getElementById('network').value;
      if (!backendDecided()) {
        return serverSilent ? "Ask this page's own server again" : 'Looking for your node…';
      }
      if (net === serverNetwork && !serverConnectMode && !getBackendOverride(net)) return 'Send now via regtest';
      if (serverName() !== 'mempool.space') return 'Send now via your node';
      if (net === 'testnet') return 'Send now via mempool.space (testnet4)';
      if (net === 'regtest') return 'Send now via mempool.space (signet)';
      return 'Send now via mempool.space';
    }

    // Where Broadcast sends to: two servers can have the same label.
    function broadcastDestination() { return `${broadcastLabel()} ${currentBase() || ''}`; }
    updateBroadcastButton();

    const TIP_ADDRESSES = {
      mainnet: 'bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f',
      testnet: 'tb1q2ylq48ne37ng9clds23xjcrxp8hmn707j5vpyk',
      regtest: 'bcrt1qrx4ree6dujheqmpd62cnws9zs0eak8v7vtuhv9',
    };

    function updateTipAddress() {
      const net = document.getElementById('network').value;
      const tip = document.getElementById('tipAddress');
      tip.value = TIP_ADDRESSES[net] || TIP_ADDRESSES.mainnet;
      syncAddressEcho(tip, document.getElementById('tipAddressFull'));
    }

    // CSP (script-src 'self') forbids inline onclick="" handlers, so the
    // donate button's navigation lives here instead of on the element. The
    // offline build (tools/build-offline.py) rewrites DONATE_HREF to an
    // absolute URL before inlining this file -- see its DONATE_URL comment.
    const DONATE_HREF = 'donate.html';
    document.getElementById('donateBtn').addEventListener('click', () => {
      window.location.href = DONATE_HREF;
    });

    function pageHasWork() {
      return document.querySelectorAll('#utxoContainer [data-utxo]').length > 0 || !!lastPsbt || !!finalPsbt || !!finalTxHex;
    }

    function networkName(value) {
      return Array.from(document.getElementById('network').options).find(o => o.value === value).text;
    }

    // [text, yes, no] for askAll(), about a switch to `to`. `late`: this page's own server was
    // found late to be on it; the text then says why it asks and what staying means.
    function networkQuestion(to, late = false) {
      // Never from the dropdown, which may show the other network by now.
      const kept = networkName(previousNetwork);
      const why = late ? `This page's own server has answered: your node is on ${networkName(to)}. ` : '';
      const stay = late && !getBackendOverride(previousNetwork) ? `If you stay on ${kept}, it uses mempool.space. ` : '';
      return [`${why}Switching networks will clear all inputs, outputs, and PSBTs. ${stay}Continue?`,
        `Switch to ${networkName(to)} and clear`, `Stay on ${kept}`];
    }

    // The network detectServer() found: does the page switch to it? Asked again when the
    // page changed or was reset meanwhile, because the user has to know about their node.
    async function askServerNetwork(to, late) {
      const select = document.getElementById('network');
      asking++;  // as in askAll()
      try {
        while (select.value !== to && (late || pageHasWork())) {
          if (select.value !== previousNetwork) {  // a no keeps this one, so the page shows it
            select.value = previousNetwork;
            continue;
          }
          const before = pageState('clear');
          const answer = await ask(...networkQuestion(to, late));
          if (!answer && pageSession === before.session) return { agreed: false, asked: true };
          if (!pageChanged(before)) return { agreed: answer, asked: true };
        }
        return { agreed: true, asked: false };
      } finally {
        asking--;
      }
    }

    document.getElementById('network').addEventListener('change', async (e) => {
      const to = e.target.value;
      if (to === previousNetwork || !pageHasWork()) return applyNetwork(to, false);
      // The old network stays, on the page and for all work in progress, until the answer.
      e.target.value = previousNetwork;
      if (asking) return;
      const before = pageState('clear'), nothing = 'The network was not changed';
      if (await askAll([networkQuestion(to)], before, nothing) && !stopIfChanged(before, nothing)) applyNetwork(to, true);
    });

    // detectServer() always applies its network after load, also when it is the one
    // already selected. That cancels and clears nothing; it only (re)loads the fees and
    // height below. `clear`: the user has agreed to lose what is on the page.
    function applyNetwork(to, clear) {
      const select = document.getElementById('network');
      const changed = to !== previousNetwork;
      select.value = to;
      if (changed && clear) resetAll();
      if (changed) {
        previousNetwork = to;
        endPageSession();  // running lookups belong to the old network
        updateCreateButton();
        updateCombineButton();
        clearHdOrigins();  // derived addresses belong to one network
        rawTxCache.clear();
      }
      refreshAllScriptLabels();
      loadBackendForNetwork();
      fetchFeeRates().catch(() => {});
      fetchTipHeight();
      updateBroadcastButton();
      updateTipAddress();
      // Re-validate fetch address
      const fa = document.getElementById('fetchAddress');
      if (fa.value.trim()) {
        colourField(fa, isFetchable(fa.value.trim()));
      }
    }

    function updateFeeCalc() {
      hidePsbtResult();
      const feeRateSat = parseFloat(document.getElementById('feeRate').value) || 0;
      const utxos = document.querySelectorAll('[data-utxo]');
      const totalIn = Array.from(utxos).reduce((s, r) => s + (+r.querySelectorAll('input')[2].value || 0), 0);

      let feeText = '', tooLarge = false;
      let estFee = 0;
      const sats = n => n.toLocaleString('en-US');  // vB too
      // The warning is an element of its own, for its colour.
      const warning = (tag, text) => {
        const el = document.createElement(tag);
        el.className = 'too-large';
        el.textContent = text;
        return el;
      };
      const showSummary = (el, text) => {
        el.textContent = text;
        if (tooLarge) el.append(' ', warning('span', `⚠ too large to send${removeOffer ? ': open\u00a0to\u00a0fix' : ''}`));
      };
      if (totalIn > 0 && feeRateSat > 0) {
        const vsize = estimateVsize();
        estFee = Math.ceil(feeRateSat * vsize);
        const totalOut = Array.from(document.querySelectorAll('#outputContainer [data-output]'))
          .reduce((s, r) => s + (parseInt(r.querySelector('.output-value').value) || 0), 0)
          + (parseInt(document.getElementById('tipSats').value) || 0);
        feeText = `Estimated fee: ${sats(estFee)} sats (${sats(vsize)} vB, ${(estFee / totalIn * 100).toFixed(2)}%)`;
        // Money no output claims goes to the miner on top of the estimate.
        const unassigned = totalIn - totalOut - estFee;
        if (unassigned > 0) feeText += ` | Unassigned: ${sats(unassigned)} sats`;
        tooLarge = vsize > MAX_RELAY_VSIZE;
      } else if (totalIn > 0) {
        feeText = '(enter fee rate to estimate fee)';
      }

      const feeCalc = document.getElementById('feeCalc');
      feeCalc.textContent = feeText;
      removeOffer = 0;
      if (tooLarge) {
        const { vsize, outputsAlone } = overRelaySize();
        let text = `⚠ Too large to send: about ${sats(vsize)} vB, the limit is ` +
          `${sats(MAX_RELAY_VSIZE)} vB. Remove some ${outputsAlone ? 'outputs' : 'coins'}.`;
        let about = '';
        if (!outputsAlone) {
          const { rows, sats: held, incomplete } = smallestCoinsToRemove();
          if (rows) {
            removeOffer = rows.length;
            about = document.createElement('div');
            about.className = 'smallest-coins';
            about.textContent = removeOffer === 1 ? `The smallest coin is worth ${sats(held)} sats.`
              : `The ${sats(removeOffer)} smallest coins are worth ${sats(held)} sats together.`;
          }
          else if (incomplete) text += ` ${sats(incomplete)} incomplete coin${incomplete === 1 ? '' : 's'}: complete or remove ${incomplete === 1 ? 'it' : 'them'} first.`;
        }
        feeCalc.append(warning('div', text), about);
      }
      updateRemoveButton();
      feeCalc.style.display = feeText ? '' : 'none';

      // Update collapsed summary: "~110 sats • Slow (1 sat/vB) | 0.02%"
      const summary = document.getElementById('feeRateSummary');
      if (summary) {
        if (window.__OFFLINE_BUILD__) {
          // No mempool.space to suggest a rate from -- always say so, plus
          // the computed estimate once a rate is entered.
          let text = 'offline \u2014 enter fee rate manually';
          if (feeRateSat > 0) {
            const feePct = (totalIn > 0 && estFee) ? (estFee / totalIn * 100).toFixed(2) : '';
            text += ` (${feeRateSat} sat/vB`;
            if (estFee) text += `, ~${sats(estFee)} sats`;
            if (feePct) text += ` | ${feePct}%`;
            text += ')';
          }
          showSummary(summary, text);
        } else if (feeRateSat > 0) {
          const activeBtn = document.querySelector('.fee-preset.active');
          const speedLabel = activeBtn ? activeBtn.dataset.speed.charAt(0).toUpperCase() + activeBtn.dataset.speed.slice(1) : '';
          const feePct = (totalIn > 0 && estFee) ? (estFee / totalIn * 100).toFixed(2) : '';
          let text = '';
          if (estFee) text += `~${sats(estFee)} sats \u2022 `;
          if (speedLabel) text += `${speedLabel} (${feeRateSat} sat/vB)`;
          else text += `${feeRateSat} sat/vB`;
          if (feePct) text += ` | ${feePct}%`;
          showSummary(summary, text);
        } else {
          summary.textContent = '';
        }
      }
    }
    window.updateFeeCalc = updateFeeCalc;   // make it global for inline handlers

    const feeCalc = document.getElementById('feeCalc');

    document.getElementById('utxoContainer')
        .addEventListener('input', () => { endRemovalUndo(true); updateOutputPercentages(); });
    document.getElementById('removeSmallest').addEventListener('click', (e) => { if (!meantForTheOther(e)) removeSmallestCoins(); });
    document.getElementById('undoRemove').addEventListener('click', (e) => { if (!meantForTheOther(e)) undoRemoval(); });
    // Address types differ in size, so the Wipe amount follows the address too.
    // (The amount fields have their own listener.)
    document.getElementById('outputContainer').addEventListener('input', (e) => {
      if (e.target.classList.contains('output-address')) updateOutputPercentages();
    });
    document.getElementById('feeRate')
        .addEventListener('input', () => {
          document.querySelectorAll('.fee-preset').forEach(b => b.classList.remove('active'));
          updateOutputPercentages();
        });

    // Add one default empty output row with Wipe enabled
    addOutput();
    const defaultWipe = document.querySelector('#outputContainer [data-output] .output-wipe');
    if (defaultWipe) { defaultWipe.checked = true; handleWipeToggle(defaultWipe.closest('[data-output]')); }

    // Initialize step layout and tip visibility
    updateStepLayout();
    updateTipAddress();
    loadBackendForNetwork();

    // Offline build: UI tweaks that don't fit the per-function guards above.
    // Everything here is additive DOM the online page also ships (hidden by
    // default) -- see CLAUDE.md's Offline build section for the full list of
    // guarded behaviors this pairs with.
    if (window.__OFFLINE_BUILD__) {
      document.getElementById('offlineBadge').style.display = '';
      document.getElementById('utxoFetchGroup').style.display = 'none';
      document.getElementById('offlineFetchHint').style.display = '';
      document.getElementById('whenSent').textContent = 'Nothing is sent from this page.';
      document.getElementById('feePresets').style.display = 'none';
      if (!document.getElementById('feeRate').value) document.getElementById('feeRate').value = '1';
      updateFeeCalc();
      document.getElementById('showFinalTxQr').style.display = '';
      // No localhost/self backend has any meaning here: Tor Browser on Tails
      // cannot reach localhost, and this build's CSP is connect-src 'none' --
      // no network request of any kind can leave the page.
      document.getElementById('backendGroup').style.display = 'none';
    }

    // Test hook — expose internal functions for automated testing
    if (window.__TEST_MODE__) {
      window._fn = {
        validateBitcoinAddress, validateScriptPubKey, decodeAddressFromScript,
        hexToBytes, estimateVirtualSize, createPsbtFromInputs, getSelectedNetwork,
        toXOnly, isTaprootScript, taprootInternalKey, signInputWithWif, isInputSigned,
        isP2shScript, inputPubkey, p2shP2wpkhRedeemScript, clearFetchInputIfStill,
        getMempoolBaseUrl, fetchRawTx, fetchAllNonWitnessUtxos, fetchUtxos, txRetryPause, isEditableRow,
        coinVsizes, tooLargeProblem, signingLabel,
        fetchFeeRates, rawTxCache,
        colourField, addInput, addFetchedInput, addOutput, updateFeeCalc,
        normalizeExtendedKey, getRelativePath, derivePublicKeyFromXpub,
        isExtendedKey, getOriginalVersionHex, pubkeyToAddress,
        openHdImport, hdPickType, hdDerive, hdFullPath, importHdAddresses, hdRenderList,
        get hdState() { return hd; },
        get XPUB_ADDRESS_TYPES() { return XPUB_ADDRESS_TYPES; },
        refreshAllScriptLabels, downloadPsbt,
        getAvailableSats, estimateVsize, gatherOutputs, updateOutputPercentages,
        handleWipeToggle, recalcWipeOutput, renderQrToCanvas, hidePsbtResult,
        addPsbtToList, removePsbtFromList, renderPsbtList,
        handleScannedQR, handleBBQrPart, handleURPart,
        startQrScanner, stopQrScanner,
        // Fetch QR scanner
        parseFetchQrData, handleFetchScannedQR,
        startFetchQrScanner, stopFetchQrScanner,
        // WIF support (WeakMap — never data-wif attributes)
        isWif, fetchUtxosFromWif, allUtxosHaveWif, someUtxosHaveWif,
        getRowWif, setRowWif, clearRowWif, syncWifUi, bindWifControls,
        escapeHtml, validateUtxoShape, rememberAddressOrigin,
        outputOriginFields, knownOriginFor, setHdFingerprint, clearHdOrigins, gatherInputs, outpointsOnPage,
        // Sighash policy
        sighashName, isStrictDerSignature, checkPsbtSighashes, checkFinalTxSighashes, checkFinalTx,
        checkPrevoutsAgree, foreignPsbtTotals, finalizedInputProblem,
        // Form changed after Create
        formChangedSinceCreate, formChangedQuestion,
        get createdForm() { return createdForm; },
        wifMatchesTaprootScript, pubkeyCorrespondsToAddress,
        // Intent integrity (H4)
        freezeIntentFromPsbt, clearIntent, assertMatchesIntent, acceptFinalTxHex,
        outsFromPsbtOrTx, intentFromPsbtOrTx, foreignTxQuestion,
        // Questions and messages: open one with either
        tell, ask,
        get intentSnapshot() { return intentSnapshot; },
        get knownOriginsByAddress() { return knownOriginsByAddress; },
        // Tip
        updateTipSummary, recalcTipIfPreset, updateTipAddress, getTipOutputCount,
        get TIP_ADDRESSES() { return TIP_ADDRESSES; },
        // Witness / key-origin guards
        isFullKeyPath, hasKeyOrigin, inputsMissingKeyOrigin, missingKeyOriginMessage,
        isWitnessProgramScript, checkPsbtFinalizedInputs, checkFinalTxWitness,
        rowScriptsByOutpoint, looksLikeAccountPath,
        // Transaction preview (PSBT Decoder)
        renderTxPreview, renderFinalPreview, txPreviewInfo, decoderUrl, getOfflineDecoderDoc,
        get PSBT_DECODER_URL() { return PSBT_DECODER_URL; },
        get PREVIEW_OPEN_MAX_INPUTS() { return PREVIEW_OPEN_MAX_INPUTS; },
        get lastPsbt() { return lastPsbt; },
        get finalPsbt() { return finalPsbt; },
        set finalPsbt(v) { finalPsbt = v; },
        set finalTxHex(v) { finalTxHex = v; },
        // Lock time
        validateLocktime, getSelectedLocktime, getLocktimeMode, setLocktimeMode,
        fetchTipHeight, updateLocktimeSummary, locktimeIsFuture, resetLocktime,
        get tipHeight() { return tipHeight; },
        set txRetryUnit(ms) { txRetryUnit = ms; },
        set tipHeight(v) { tipHeight = v; tipHeightFetchedAt = Date.now(); },
        get locktimeAuto() { return locktimeAuto; },
        // Step wizard
        setStep, showCard, updateStepLayout, resetAll,
        get psbtAccumulator() { return psbtAccumulator; },
        get finalTxHex() { return finalTxHex; },
        get serverMode() { return serverMode; },
        // As if server.py had answered for the selected network.
        set serverMode(v) { serverMode = v; serverNetwork = v ? document.getElementById('network').value : null; },
        get serverConnectMode() { return serverConnectMode; },
        set serverConnectMode(v) { serverConnectMode = v; },
        utxoFetchTimeoutMs,
        get networkDetected() { return networkDetected; },
        // Custom backend
        getBackendOverride, setBackendOverride, validateBackendOrigin,
        probeBackendUrl, applyBackendOverride, resetBackendOverride,
        updateBackendSummary, loadBackendForNetwork,
        get BACKEND_STORAGE_PREFIX() { return BACKEND_STORAGE_PREFIX; },
      };
      window._bitcoin = bitcoin;
      window._Buffer = Buffer;
      window._ecc = ecc;
      window._ECPair = ECPair;
      // Expand collapsible sections for test access
      document.getElementById('feeRateBody').style.display = '';
      document.getElementById('feeRateChevron').style.transform = '';
      document.getElementById('tipBody').style.display = '';
      document.getElementById('tipChevron').style.transform = '';
      document.getElementById('locktimeBody').style.display = '';
      document.getElementById('locktimeChevron').style.transform = '';
      document.getElementById('backendBody').style.display = '';
      document.getElementById('backendChevron').style.transform = '';
      // Tests sign address-fetched inputs with Bitcoin Core (which matches by
      // address), so the software-signer claim is on by default in test mode.
      // Tests of the block itself untick it explicitly.
      document.getElementById('softwareSignerOverride').checked = true;
    }
