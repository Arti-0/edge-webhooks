/**
 * HMAC-SHA256 (RFC 2104 / FIPS 198-1), built on the pure SHA-256 core.
 * Verified against the RFC 4231 test vectors in tests/hmac.test.ts.
 */
import { bytesToHex, sha256, toBytes } from "./sha256";

/** SHA-256 processes 64-byte blocks; HMAC pads/derives keys to that size. */
const BLOCK_SIZE = 64;

/** HMAC-SHA256 of `message` under `key`, as 32 raw bytes. */
export function hmacSha256(
  key: string | Uint8Array,
  message: string | Uint8Array,
): Uint8Array {
  // RFC 2104 §2: keys longer than the block size are hashed first; shorter
  // keys are zero-padded to the block size (the pads below start zeroed).
  let keyBytes = toBytes(key);
  if (keyBytes.length > BLOCK_SIZE) keyBytes = sha256(keyBytes);

  const innerPad = new Uint8Array(BLOCK_SIZE).fill(0x36);
  const outerPad = new Uint8Array(BLOCK_SIZE).fill(0x5c);
  for (let i = 0; i < keyBytes.length; i++) {
    innerPad[i] ^= keyBytes[i];
    outerPad[i] ^= keyBytes[i];
  }

  // H((K ^ ipad) || message)
  const messageBytes = toBytes(message);
  const innerInput = new Uint8Array(BLOCK_SIZE + messageBytes.length);
  innerInput.set(innerPad);
  innerInput.set(messageBytes, BLOCK_SIZE);
  const innerDigest = sha256(innerInput);

  // H((K ^ opad) || inner digest)
  const outerInput = new Uint8Array(BLOCK_SIZE + innerDigest.length);
  outerInput.set(outerPad);
  outerInput.set(innerDigest, BLOCK_SIZE);
  return sha256(outerInput);
}

/** HMAC-SHA256 as a lowercase hex string. */
export function hmacSha256Hex(
  key: string | Uint8Array,
  message: string | Uint8Array,
): string {
  return bytesToHex(hmacSha256(key, message));
}
