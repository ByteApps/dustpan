/**
 * Pure JavaScript decoder and encoder for UR codes, the animated QR codes in which SeedSigner,
 * Passport and others show a signed PSBT and scan an unsigned one. Zero external dependencies.
 *
 * Written from the specifications of Blockchain Commons:
 *   BCR-2020-005  Uniform Resources (ur:type/... and ur:type/seq-len/...)
 *   BCR-2020-012  Bytewords (minimal style: first and last letter of each word)
 *   BCR-2024-001  Multipart UR (fountain codes)
 *   BCR-2020-006  crypto-psbt (a CBOR byte string)
 * The random numbers and the order of the draws follow their reference bc-ur (BSD-2-Clause-Patent),
 * as every decoder and encoder must; no code was copied from it or from its ports.
 *
 * What the decoder gets comes from a camera and is not trusted. receive() never throws,
 * holds at most `total` parts of one message, and does a bounded amount of work per
 * frame. It never puts scanned data into a message, except the type (a-z, 0-9, -).
 */
const URDecoder = (function () {
  'use strict';

  const MAX_TEXT = 8000;    // characters; one QR code holds 7089 at most
  const MAX_PARTS = 4000;   // 2 MB in parts of 525 bytes
  const MAX_BYTES = 2 * 1024 * 1024;
  const PSBT_TYPES = ['crypto-psbt', 'psbt', 'bytes'];  // each is a CBOR byte string

  // The message is one of the reasons below, never scanned data.
  class Refused extends Error {}
  const refuse = reason => { throw new Refused(reason); };

  // ============================================================
  // Bytewords, CRC-32
  // ============================================================

  const WORDS =
    'able acid also apex aqua arch atom aunt away axis back bald barn belt beta bias ' +
    'blue body brag brew bulb buzz calm cash cats chef city claw code cola cook cost ' +
    'crux curl cusp cyan dark data days deli dice diet door down draw drop drum dull ' +
    'duty each easy echo edge epic even exam exit eyes fact fair fern figs film fish ' +
    'fizz flap flew flux foxy free frog fuel fund gala game gear gems gift girl glow ' +
    'good gray grim guru gush gyro half hang hard hawk heat help high hill holy hope ' +
    'horn huts iced idea idle inch inky into iris iron item jade jazz join jolt jowl ' +
    'judo jugs jump junk jury keep keno kept keys kick kiln king kite kiwi knob lamb ' +
    'lava lazy leaf legs liar limp lion list logo loud love luau luck lung main many ' +
    'math maze memo menu meow mild mint miss monk nail navy need news next noon note ' +
    'numb obey oboe omit onyx open oval owls paid part peck play plus poem pool pose ' +
    'puff puma purr quad quiz race ramp real redo rich road rock roof ruby ruin runs ' +
    'rust safe saga scar sets silk skew slot soap solo song stub surf swan taco task ' +
    'taxi tent tied time tiny toil tomb toys trip tuna twin ugly undo unit urge user ' +
    'vast very veto vial vibe view visa void vows wall wand warm wasp wave waxy webs ' +
    'what when whiz wolf work yank yawn yell yoga yurt zaps zero zest zinc zone zoom';

  const BYTE_OF = new Int16Array(26 * 26).fill(-1);
  const LETTERS_OF = WORDS.split(' ').map(word => (word[0] + word[3]).toUpperCase());
  WORDS.split(' ').forEach((word, byte) => {
    BYTE_OF[(word.charCodeAt(0) - 97) * 26 + word.charCodeAt(3) - 97] = byte;
  });

  const CRC_TABLE = new Uint32Array(256).map((_, n) => {
    for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
    return n;
  });

  function crc32(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }

  // Lower-case minimal bytewords to bytes, without the CRC-32 they end with
  function decodeBytewords(text) {
    if (text.length % 2 || text.length < 10) refuse('unreadable');
    const bytes = new Uint8Array(text.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      const first = text.charCodeAt(2 * i) - 97, last = text.charCodeAt(2 * i + 1) - 97;
      const byte = first >= 0 && first < 26 && last >= 0 && last < 26 ? BYTE_OF[first * 26 + last] : -1;
      if (byte < 0) refuse('unreadable');
      bytes[i] = byte;
    }
    const end = bytes.length - 4;
    const body = bytes.subarray(0, end);
    if (crc32(body) !== new DataView(bytes.buffer).getUint32(end)) refuse('unreadable');
    return body;
  }

  // Bytes and their CRC-32 to minimal bytewords, in upper case for the alphanumeric mode of QR codes
  function encodeBytewords(bytes) {
    const crc = new DataView(new ArrayBuffer(4));
    crc.setUint32(0, crc32(bytes));
    let text = '';
    for (const byte of bytes) text += LETTERS_OF[byte];
    for (let i = 0; i < 4; i++) text += LETTERS_OF[crc.getUint8(i)];
    return text;
  }

  // ============================================================
  // CBOR: only what a UR needs, in its one deterministic form
  // ============================================================

  const UINT = 0, BYTES = 2, ARRAY = 4;

  function cborReader(bytes) {
    let pos = 0;
    // The number in the head of the next item, which must be of this major type
    function head(major) {
      if (pos >= bytes.length || bytes[pos] >> 5 !== major) refuse('unreadable');
      const info = bytes[pos++] & 31;
      if (info < 24) return info;
      if (info > 26) refuse('unreadable');  // 64 bits, or indefinite length
      const size = 1 << (info - 24);
      if (pos + size > bytes.length) refuse('unreadable');
      let value = 0;
      for (let i = 0; i < size; i++) value = value * 256 + bytes[pos++];
      if (value < [24, 0x100, 0x10000][info - 24]) refuse('unreadable');  // not the shortest form
      return value;
    }
    return {
      uint: () => head(UINT),
      array: () => head(ARRAY),
      bytes() {
        const length = head(BYTES);
        if (length > bytes.length - pos) refuse('unreadable');
        pos += length;
        return bytes.subarray(pos - length, pos);
      },
      end() { if (pos !== bytes.length) refuse('unreadable'); },
    };
  }

  // The head of an item, in the shortest form, for numbers below 2^32
  function cborHead(major, value) {
    const type = major << 5;
    if (value < 24) return [type | value];
    if (value < 0x100) return [type | 24, value];
    if (value < 0x10000) return [type | 25, value >>> 8, value & 0xff];
    return [type | 26, value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
  }

  function cborBytes(before, bytes) {
    const head = [...before, ...cborHead(BYTES, bytes.length)];
    const out = new Uint8Array(head.length + bytes.length);
    out.set(head);
    out.set(bytes, head.length);
    return out;
  }

  // ============================================================
  // Which fragments a part mixes
  // ============================================================

  const SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  // SHA-256 of at most 55 bytes, as a DataView. Only seeds the generator below.
  function sha256Short(bytes) {
    const w = new Uint32Array(64);
    bytes.forEach((byte, i) => { w[i >> 2] |= byte << (24 - 8 * (i & 3)); });
    w[bytes.length >> 2] |= 0x80 << (24 - 8 * (bytes.length & 3));
    w[15] = bytes.length * 8;
    const ror = (x, n) => (x >>> n) | (x << (32 - n));
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = w[i - 16] + (ror(x, 7) ^ ror(x, 18) ^ (x >>> 3)) + w[i - 7] + (ror(y, 17) ^ ror(y, 19) ^ (y >>> 10));
    }
    const start = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let [a, b, c, d, e, f, g, h] = start;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
      const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    const out = new DataView(new ArrayBuffer(32));
    [a, b, c, d, e, f, g, h].forEach((word, i) => out.setUint32(4 * i, word + start[i]));
    return out;
  }

  // xoshiro256**, seeded with the SHA-256 of `seed`
  function xoshiro256(seed) {
    const digest = sha256Short(seed);
    const u64 = x => BigInt.asUintN(64, x);
    const rotl = (x, n) => u64(x << n) | (x >> (64n - n));
    let s0 = digest.getBigUint64(0), s1 = digest.getBigUint64(8);
    let s2 = digest.getBigUint64(16), s3 = digest.getBigUint64(24);
    function next() {
      const result = u64(rotl(u64(s1 * 5n), 7n) * 9n);
      const t = u64(s1 << 17n);
      s2 ^= s0; s3 ^= s1; s1 ^= s2; s0 ^= s3; s2 ^= t;
      s3 = rotl(s3, 45n);
      return result;
    }
    const nextDouble = () => Number(next()) / 18446744073709551616;  // can round up to 1
    // An integer from low to high, both included
    const nextInt = (low, high) => Math.min(high, Math.floor(nextDouble() * (high - low + 1) + low));
    return { next, nextDouble, nextInt };
  }

  // Alias method (Walker, Vose): draws an index with the given relative weights.
  // The order of the additions is part of the standard: another one rounds differently.
  function aliasSampler(weights) {
    const n = weights.length;
    let sum = 0;
    for (const weight of weights) sum += weight;
    const share = weights.map(weight => (weight * n) / sum);
    const small = [], large = [];
    for (let i = n - 1; i >= 0; i--) (share[i] < 1 ? small : large).push(i);
    const keep = new Float64Array(n).fill(1), alias = new Uint32Array(n);
    while (small.length && large.length) {
      const less = small.pop(), more = large.pop();
      keep[less] = share[less];
      alias[less] = more;
      share[more] += share[less] - 1;
      (share[more] < 1 ? small : large).push(more);
    }
    return rng => {
      const r1 = rng.nextDouble(), r2 = rng.nextDouble();
      const i = Math.min(n - 1, Math.floor(n * r1));
      return r2 < keep[i] ? i : alias[i];
    };
  }

  let degreeSampler = null, degreeSamplerSize = 0;  // for the last seqLen only

  function chooseDegree(seqLen, rng) {
    if (degreeSamplerSize !== seqLen) {
      degreeSampler = aliasSampler(Array.from({ length: seqLen }, (_, i) => 1 / (i + 1)));
      degreeSamplerSize = seqLen;
    }
    return degreeSampler(rng) + 1;
  }

  // The first `count` of a shuffled list: the rest of the shuffle changes nothing
  function shuffledStart(items, count, rng) {
    const left = items.slice(), picked = [];
    while (picked.length < count) picked.push(left.splice(rng.nextInt(0, left.length - 1), 1)[0]);
    return picked;
  }

  // Fragments (from 0) in part seqNum (from 1): the first seqLen parts are the plain fragments
  function chooseFragments(seqNum, seqLen, checksum) {
    if (seqNum <= seqLen) return [seqNum - 1];
    const seed = new DataView(new ArrayBuffer(8));
    seed.setUint32(0, seqNum);
    seed.setUint32(4, checksum);
    const rng = xoshiro256(new Uint8Array(seed.buffer));
    const degree = chooseDegree(seqLen, rng);
    return shuffledStart(Array.from({ length: seqLen }, (_, i) => i), degree, rng);
  }

  // ============================================================
  // One message in parts
  // ============================================================

  // Each part is an equation: the XOR of some fragments. They are kept solved as far as
  // possible (Gauss-Jordan): rows[i] is the only row that contains fragment i, and what else
  // it contains has no row yet. So at most `total` rows are held, a part that says nothing
  // new is dropped, and one part costs at most 2 x total row additions. No queue, no recursion.
  function createMessage({ total, messageLength, checksum, fragmentLength }) {
    const maskWords = Math.ceil(total / 32);
    const rows = new Array(total).fill(null);
    let useful = 0;

    // The mask of the fragments, then the data, in one array
    function add(into, from) {
      for (let i = 0; i < into.length; i++) into[i] ^= from[i];
    }
    const has = (row, i) => (row[i >> 5] >>> (i & 31)) & 1;
    const dataOf = row => new Uint8Array(row.buffer, maskWords * 4, fragmentLength);

    function firstFragment(row) {
      for (let w = 0; w < maskWords; w++) {
        if (row[w]) return w * 32 + 31 - Math.clz32(row[w] & -row[w]);
      }
      return -1;
    }

    function isPlain(row, i) {
      for (let w = 0; w < maskWords; w++) {
        if (row[w] !== (w === i >> 5 ? (1 << (i & 31)) >>> 0 : 0)) return false;
      }
      return true;
    }

    return {
      add(seqNum, data) {
        const fragments = chooseFragments(seqNum, total, checksum);
        const row = new Uint32Array(maskWords + Math.ceil(fragmentLength / 4));
        dataOf(row).set(data);
        for (const i of fragments) row[i >> 5] |= 1 << (i & 31);
        for (const i of fragments) if (rows[i]) add(row, rows[i]);
        const own = firstFragment(row);
        if (own < 0) return;
        for (const other of rows) if (other && has(other, own)) add(other, row);
        rows[own] = row;
        useful++;
      },
      progress: () => ({
        total,
        useful,  // parts that count: the message is complete when all `total` are there
        recovered: rows.reduce((sum, row, i) => sum + (row && isPlain(row, i) ? 1 : 0), 0),
      }),
      isComplete: () => useful === total,
      join() {
        const message = new Uint8Array(messageLength);
        rows.forEach((row, i) => {
          const start = i * fragmentLength;
          message.set(dataOf(row).subarray(0, messageLength - start), start);
        });
        return crc32(message) === checksum ? message : null;
      },
    };
  }

  // ============================================================
  // The decoder
  // ============================================================

  // "ur:type/words" or "ur:type/seq-len/words", in lower case
  function parseFrame(text) {
    const match = /^ur:([a-z0-9-]{1,40})\/(?:([1-9]\d{0,9})-([1-9]\d{0,9})\/)?([a-z]+)$/.exec(text);
    if (!match) refuse('unreadable');
    const [, type, seqNum, seqLen, words] = match;
    const body = decodeBytewords(words);
    if (!seqNum) return { type, body };

    const cbor = cborReader(body);
    if (cbor.array() !== 5) refuse('unreadable');
    const frame = { type, seqNum: cbor.uint(), total: cbor.uint(), messageLength: cbor.uint(),
      checksum: cbor.uint(), data: cbor.bytes() };
    cbor.end();
    frame.fragmentLength = frame.data.length;
    if (frame.seqNum !== Number(seqNum) || frame.total !== Number(seqLen)) refuse('unreadable');
    if (frame.total > MAX_PARTS || frame.messageLength > MAX_BYTES + 5) refuse('too-large');
    // All fragments have the same length; only the last one is padded
    if (!frame.messageLength || Math.ceil(frame.messageLength / frame.fragmentLength) !== frame.total) {
      refuse('unreadable');
    }
    frame.message = [type, frame.total, frame.messageLength, frame.checksum, frame.fragmentLength].join();
    return frame;
  }

  const isPsbt = bytes => [0x70, 0x73, 0x62, 0x74, 0xff].every((byte, i) => bytes[i] === byte);

  function create() {
    let current = null;    // { id, parts }: the message being put together
    let stranger = null;   // the last frame, when it belongs to another message
    let failed = null;     // { id, seqNum, reason }: the frame that completed a message without a PSBT
    // The camera reads each code several times. Only frames that count are remembered: any
    // other text can be a seed, and must not stay in memory.
    let lastText = null, lastResult = null;

    function reset() {
      current = stranger = failed = lastText = lastResult = null;
    }

    function unwrap(type, message, total) {
      const cbor = cborReader(message);
      const bytes = cbor.bytes().slice();
      cbor.end();
      if (bytes.length > MAX_BYTES) refuse('too-large');
      return { state: 'complete', type, bytes, total };
    }

    function take(frame) {
      // Complete in itself: the message in progress stays as it is
      if (!frame.message) return unwrap(frame.type, frame.body, 1);
      if (frame.total === 1) {
        const message = frame.data.subarray(0, frame.messageLength);
        if (crc32(message) !== frame.checksum) refuse('unreadable');
        return unwrap(frame.type, message, 1);
      }
      // Seen again: a new start would take the reason off the screen at once
      if (failed && failed.id === frame.message && failed.seqNum === frame.seqNum) refuse(failed.reason);
      failed = null;
      let frames = [frame];
      if (current && current.id !== frame.message) {
        // Another code is shown, or one frame went wrong: the second frame in a row tells
        if (!stranger || stranger.message !== frame.message || stranger.seqNum === frame.seqNum) {
          stranger = frame;
          return { state: 'progress', type: current.type, ...current.parts.progress() };
        }
        frames = [stranger, frame];
      }
      stranger = null;
      if (!current || current.id !== frame.message) {
        current = { id: frame.message, type: frame.type, parts: createMessage(frame) };
      }
      const { parts } = current;
      for (const { seqNum, data } of frames) if (!parts.isComplete()) parts.add(seqNum, data);
      if (parts.isComplete()) {
        reset();
        const message = parts.join();
        let reason = 'damaged';
        if (message) {
          try {
            const result = unwrap(frame.type, message, frame.total);
            if (!isPsbt(result.bytes)) failed = { id: frame.message, seqNum: frame.seqNum, reason: 'other-content' };
            return result;
          } catch (err) {
            if (!(err instanceof Refused)) throw err;
            reason = 'other-content';  // never 'too-large': parseFrame() has checked the length
          }
        }
        failed = { id: frame.message, seqNum: frame.seqNum, reason };
        refuse(reason);
      }
      return { state: 'progress', type: frame.type, ...parts.progress() };
    }

    /**
     * One scanned text. Returns one of
     *   { state: 'progress', type, recovered, useful, total }
     *   { state: 'complete', type, bytes, total }
     *   { state: 'other-type', type }              nothing that can hold a PSBT
     *   { state: 'refused', reason }               'unreadable' | 'damaged' | 'other-content' | 'too-large'
     * The parts collected so far are dropped when all are there, also if the whole is 'damaged'
     * (wrong checksum) or has 'other-content' (right checksum, but not one byte string), and when
     * two frames of another message come in a row.
     */
    function receive(text) {
      if (typeof text !== 'string' || text.length > MAX_TEXT) return { state: 'refused', reason: 'unreadable' };
      if (text === lastText) return lastResult;
      let result;
      try {
        const lower = text.toLowerCase();
        const named = /^ur:([a-z0-9-]{1,40})\//.exec(lower);
        result = named && !PSBT_TYPES.includes(named[1])
          ? { state: 'other-type', type: named[1] }
          : take(parseFrame(lower));
      } catch (err) {
        result = { state: 'refused', reason: err instanceof Refused ? err.message : 'unreadable' };
      }
      if (result.state === 'progress') {
        lastText = text;
        lastResult = result;
      }
      return result;
    }

    return Object.freeze({ receive, reset });
  }

  // ============================================================
  // The encoder
  // ============================================================

  // Both SeedSigner and Passport Prime read this type; SeedSigner does not know the newer 'psbt'.
  const FRAME_START = 'UR:CRYPTO-PSBT/';
  // Bytes of the message per frame. Small frames are easier to film; a long message gets larger
  // ones, so that it does not take too many. The largest frame (part 4294967295 with 500 bytes) has
  // fewer than the 1249 characters that a QR code of version 20 and level L holds.
  const FRAGMENT = 200, FRAGMENT_LARGEST = 500, PARTS_WANTED = 100;

  // Each frame of the message by its number, from 1
  function createFrames(bytes, maxFragment) {
    if (!(bytes instanceof Uint8Array)) throw new RangeError('The PSBT must be a Uint8Array');
    if (!bytes.length) throw new RangeError('The PSBT is empty');
    if (bytes.length > MAX_BYTES) throw new RangeError('The PSBT is too large for a UR code');
    if (maxFragment !== undefined && !(Number.isInteger(maxFragment) && maxFragment > 0)) {
      throw new RangeError('The fragment length must be a whole number above 0');
    }
    const message = cborBytes([], bytes);  // a copy
    const most = maxFragment ||
      Math.min(FRAGMENT_LARGEST, Math.max(FRAGMENT, Math.ceil(message.length / PARTS_WANTED)));
    const total = Math.ceil(message.length / most);
    const fragmentLength = Math.ceil(message.length / total);
    const checksum = crc32(message);

    function frame(seqNum) {
      if (total === 1) return FRAME_START + encodeBytewords(message);
      const data = new Uint8Array(fragmentLength);  // zeros, which also pad the last fragment
      for (const i of chooseFragments(seqNum, total, checksum)) {
        const start = i * fragmentLength, length = Math.min(fragmentLength, message.length - start);
        for (let k = 0; k < length; k++) data[k] ^= message[start + k];
      }
      const numbers = [seqNum, total, message.length, checksum].flatMap(n => cborHead(UINT, n));
      return `${FRAME_START}${seqNum}-${total}/${encodeBytewords(cborBytes([...cborHead(ARRAY, 5), ...numbers], data))}`;
    }
    return { total, frame };
  }

  // Part numbers have 32 bits. After the last one the plain parts come again.
  const seqNumAfter = seqNum => (seqNum < 0xffffffff ? seqNum + 1 : 1);

  /**
   * The frames that show a PSBT, for ever: next() gives each in upper case. With total 1 it is
   * always the same one; otherwise the plain parts 1 to total, then mixed ones, any of which can
   * stand in for a frame that the camera missed.
   * Throws a RangeError for anything but 1 to MAX_BYTES bytes. maxFragment is for the tests.
   */
  function createEncoder(bytes, maxFragment) {
    const { total, frame } = createFrames(bytes, maxFragment);
    let seqNum = 1;
    return Object.freeze({
      total,
      next() {
        const text = frame(seqNum);
        seqNum = seqNumAfter(seqNum);
        return text;
      },
    });
  }

  return Object.freeze({
    create,
    createEncoder,
    isUR: text => typeof text === 'string' && /^ur:/i.test(text),
    MAX_PARTS, MAX_BYTES,
    // For the tests
    crc32, decodeBytewords, xoshiro256, aliasSampler, chooseDegree, shuffledStart, chooseFragments,
    createFrames, seqNumAfter,
  });
})();

if (typeof window !== 'undefined') {
  window.URDecoder = URDecoder;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = URDecoder;
}
