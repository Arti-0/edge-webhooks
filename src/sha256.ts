/**
 * SHA-256 (FIPS 180-4) in pure TypeScript.
 *
 * No imports, no platform crypto. This exists for runtimes where
 * `node:crypto` is unavailable and `crypto.subtle` is not guaranteed —
 * database-embedded mutation runtimes, restricted edge sandboxes — yet
 * webhook signatures still have to be checked there. Synchronous,
 * deterministic, and verified against the NIST FIPS 180-4 vectors in
 * tests/sha256.test.ts.
 */

/**
 * FIPS 180-4 §4.2.2 round constants: the first 32 bits of the fractional
 * parts of the cube roots of the first 64 primes.
 */
const ROUND_CONSTANTS = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Rotate a 32-bit word right by `n` bits. */
const rotr = (word: number, n: number): number =>
  (word >>> n) | (word << (32 - n));

/** UTF-8-encode strings; pass byte arrays through untouched. */
export const toBytes = (data: string | Uint8Array): Uint8Array =>
  typeof data === "string" ? new TextEncoder().encode(data) : data;

/** Lowercase hex rendering of a byte array. */
export const bytesToHex = (bytes: Uint8Array): string => {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
};

/** SHA-256 digest of a string (UTF-8) or byte array, as 32 raw bytes. */
export function sha256(data: string | Uint8Array): Uint8Array {
  const message = toBytes(data);
  const byteLength = message.length;

  // §5.1.1 padding: append 0x80, zero-fill, then the message length in bits
  // as a big-endian 64-bit integer, so the total is a multiple of 64 bytes.
  const paddedLength = (((byteLength + 8) >> 6) + 1) << 6;
  const padded = new Uint8Array(paddedLength);
  padded.set(message);
  padded[byteLength] = 0x80;
  const view = new DataView(padded.buffer);
  // JS array lengths stay below 2^53, so the high word of the 64-bit bit
  // count is simply length / 2^29 (bits = length * 8, high = bits / 2^32).
  view.setUint32(paddedLength - 8, Math.floor(byteLength / 0x20000000));
  view.setUint32(paddedLength - 4, (byteLength << 3) >>> 0);

  // §5.3.3 initial hash value: fractional parts of the square roots of the
  // first 8 primes.
  const state = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const schedule = new Uint32Array(64);
  for (let offset = 0; offset < paddedLength; offset += 64) {
    // §6.2.2 step 1: prepare the message schedule.
    for (let t = 0; t < 16; t++) schedule[t] = view.getUint32(offset + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 =
        rotr(schedule[t - 15], 7) ^
        rotr(schedule[t - 15], 18) ^
        (schedule[t - 15] >>> 3);
      const s1 =
        rotr(schedule[t - 2], 17) ^
        rotr(schedule[t - 2], 19) ^
        (schedule[t - 2] >>> 10);
      schedule[t] = (schedule[t - 16] + s0 + schedule[t - 7] + s1) >>> 0;
    }

    // §6.2.2 steps 2-4: compress the block into the running state.
    let [a, b, c, d, e, f, g, h] = state;
    for (let t = 0; t < 64; t++) {
      const bigSigma1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = (h + bigSigma1 + choose + ROUND_CONSTANTS[t] + schedule[t]) >>> 0;
      const bigSigma0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (bigSigma0 + majority) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
  }

  // §6.2.2 output: the final state, big-endian.
  const digest = new Uint8Array(32);
  const digestView = new DataView(digest.buffer);
  for (let i = 0; i < 8; i++) digestView.setUint32(i * 4, state[i]);
  return digest;
}

/** SHA-256 digest as a lowercase hex string. */
export function sha256Hex(data: string | Uint8Array): string {
  return bytesToHex(sha256(data));
}
