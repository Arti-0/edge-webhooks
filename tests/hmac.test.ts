import { describe, expect, test } from "vitest";
import { hmacSha256, hmacSha256Hex } from "../src/index";

// RFC 4231 HMAC-SHA256 test vectors (§4.2-§4.5, §4.7-§4.8).
describe("hmacSha256 — RFC 4231 vectors", () => {
  test("case 1: 20-byte key", () => {
    expect(hmacSha256Hex(new Uint8Array(20).fill(0x0b), "Hi There")).toBe(
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
  });

  test("case 2: key shorter than the digest length", () => {
    expect(hmacSha256Hex("Jefe", "what do ya want for nothing?")).toBe(
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
  });

  test("case 3: combined key/data longer than the block size", () => {
    expect(
      hmacSha256Hex(new Uint8Array(20).fill(0xaa), new Uint8Array(50).fill(0xdd)),
    ).toBe(
      "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    );
  });

  test("case 4: 25-byte key, 50-byte data", () => {
    const key = new Uint8Array(25);
    for (let i = 0; i < key.length; i++) key[i] = i + 1; // 0x01..0x19
    expect(hmacSha256Hex(key, new Uint8Array(50).fill(0xcd))).toBe(
      "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    );
  });

  test("case 6: key longer than the block size (hashed first)", () => {
    expect(
      hmacSha256Hex(
        new Uint8Array(131).fill(0xaa),
        "Test Using Larger Than Block-Size Key - Hash Key First",
      ),
    ).toBe(
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    );
  });

  test("case 7: oversized key AND oversized data", () => {
    expect(
      hmacSha256Hex(
        new Uint8Array(131).fill(0xaa),
        "This is a test using a larger than block-size key and a larger " +
          "than block-size data. The key needs to be hashed before being " +
          "used by the HMAC algorithm.",
      ),
    ).toBe(
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );
  });
});

describe("hmacSha256 — shape checks", () => {
  test("raw MAC is 32 bytes and matches the hex form", () => {
    const mac = hmacSha256("key", "message");
    expect(mac.length).toBe(32);
    const hex = Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
    expect(hex).toBe(hmacSha256Hex("key", "message"));
  });

  test("string and byte keys are equivalent", () => {
    expect(hmacSha256Hex("Jefe", "msg")).toBe(
      hmacSha256Hex(new TextEncoder().encode("Jefe"), "msg"),
    );
  });
});
