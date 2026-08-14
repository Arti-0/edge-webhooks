import { describe, expect, test } from "vitest";
import { sha256, sha256Hex } from "../src/index";

// NIST FIPS 180-4 SHA-256 test vectors (also published in NIST's
// "SHA examples" companion documents).
describe("sha256 — NIST FIPS 180-4 vectors", () => {
  test("empty message", () => {
    expect(sha256Hex("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  test('one-block message ("abc")', () => {
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });

  test("two-block message", () => {
    expect(
      sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    ).toBe(
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
  });

  test('long message (one million "a" characters)', () => {
    expect(sha256Hex("a".repeat(1_000_000))).toBe(
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );
  });
});

describe("sha256 — additional shape checks", () => {
  test("multi-block input not aligned to the 64-byte block size", () => {
    // 129 bytes = 2 blocks + 1: exercises padding across a block boundary.
    // Digest cross-checked against node:crypto.
    expect(sha256Hex("a".repeat(129))).toBe(
      "c12cb024a2e5551cca0e08fce8f1c5e314555cc3fef6329ee994a3db752166ae",
    );
  });

  test("several-KB repeated input (million-char-class, reduced)", () => {
    // 8 KiB of repeated text; digest cross-checked against node:crypto.
    expect(sha256Hex("abcdefgh".repeat(1024))).toBe(
      "e65f6b521185cc13b7e8cd617641e39a68212a6b44dc77da2e59de6a2b8a7aa2",
    );
  });

  test("Uint8Array input matches the equivalent string input", () => {
    expect(sha256Hex(new TextEncoder().encode("abc"))).toBe(sha256Hex("abc"));
  });

  test("raw digest is 32 bytes and matches the hex form", () => {
    const digest = sha256("abc");
    expect(digest).toBeInstanceOf(Uint8Array);
    expect(digest.length).toBe(32);
    const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
    expect(hex).toBe(sha256Hex("abc"));
  });

  test("UTF-8 encoding of non-ASCII input", () => {
    // "é" must hash as its two UTF-8 bytes, not a single code unit.
    expect(sha256Hex("é")).toBe(sha256Hex(new Uint8Array([0xc3, 0xa9])));
  });
});
