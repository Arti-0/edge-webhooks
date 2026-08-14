import { describe, expect, test } from "vitest";
import { timingSafeEqual } from "../src/index";

describe("timingSafeEqual", () => {
  test("equal strings compare equal", () => {
    expect(timingSafeEqual("secret-token", "secret-token")).toBe(true);
    expect(timingSafeEqual("", "")).toBe(true);
  });

  test("different strings compare unequal", () => {
    expect(timingSafeEqual("secret-token", "secret-tokem")).toBe(false);
    expect(timingSafeEqual("aaaa", "bbbb")).toBe(false);
  });

  test("different lengths compare unequal (no exception, no leak)", () => {
    expect(timingSafeEqual("short", "much-longer-value")).toBe(false);
    expect(timingSafeEqual("", "x")).toBe(false);
  });

  test("prefix relationship does not make values equal", () => {
    expect(timingSafeEqual("prefix", "prefix-and-more")).toBe(false);
  });

  test("byte arrays and equivalent strings compare equal", () => {
    expect(
      timingSafeEqual(new TextEncoder().encode("abc"), "abc"),
    ).toBe(true);
  });
});
