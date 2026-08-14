/**
 * Timing-safe equality for secrets and signatures.
 *
 * A naive `a === b` bails out at the first differing character, so an
 * attacker measuring response times can recover a secret byte by byte —
 * and the length leaks immediately. Instead of comparing the inputs
 * directly, both are reduced to fixed-length SHA-256 digests and those are
 * compared in full with an XOR accumulator: the comparison always walks all
 * 32 bytes, and its duration is independent of where (or whether) the
 * inputs differ or how long either one is relative to the other.
 */
import { sha256 } from "./sha256";

/**
 * Compare two values without leaking their relationship through timing.
 * Strings are UTF-8-encoded before hashing.
 */
export function timingSafeEqual(
  a: string | Uint8Array,
  b: string | Uint8Array,
): boolean {
  const digestA = sha256(a);
  const digestB = sha256(b);
  let mismatch = 0;
  for (let i = 0; i < 32; i++) mismatch |= digestA[i] ^ digestB[i];
  return mismatch === 0;
}
