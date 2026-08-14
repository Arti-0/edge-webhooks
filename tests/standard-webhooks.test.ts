import { describe, expect, test } from "vitest";
import { hmacSha256, verifyStandardWebhook } from "../src/index";

// Official PUBLIC test vector from the Standard Webhooks specification
// (https://www.standardwebhooks.com / github.com/standard-webhooks).
// This is NOT a real secret — it is published verbatim in the spec so
// implementations can interoperate. Secret scanners may flag the `whsec_`
// prefix; that is expected and harmless here.
const SPEC_SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const SPEC_VECTOR = {
  id: "msg_p5jXN8AQM9LWM0D4loKWxJek",
  timestamp: "1614265330",
  payload: '{"test": 2432232314}',
  signature: "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
};
// Clock frozen at the vector's own timestamp so it sits inside the window.
const VECTOR_NOW_MS = 1_614_265_330_000;

/** Sign a delivery the way a Standard Webhooks sender would. */
function sign(secret: string, id: string, timestamp: string, payload: string): string {
  const key = Uint8Array.from(atob(secret.slice("whsec_".length)), (c) =>
    c.charCodeAt(0),
  );
  const mac = hmacSha256(key, `${id}.${timestamp}.${payload}`);
  return `v1,${btoa(String.fromCharCode(...mac))}`;
}

describe("verifyStandardWebhook — official spec vector", () => {
  test("accepts the vector", () => {
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        {
          id: SPEC_VECTOR.id,
          timestamp: SPEC_VECTOR.timestamp,
          signature: SPEC_VECTOR.signature,
        },
        SPEC_VECTOR.payload,
        { nowMs: VECTOR_NOW_MS },
      ),
    ).toBe(true);
  });

  test("accepts a secret passed without the whsec_ prefix", () => {
    expect(
      verifyStandardWebhook(
        SPEC_SECRET.slice("whsec_".length),
        {
          id: SPEC_VECTOR.id,
          timestamp: SPEC_VECTOR.timestamp,
          signature: SPEC_VECTOR.signature,
        },
        SPEC_VECTOR.payload,
        { nowMs: VECTOR_NOW_MS },
      ),
    ).toBe(true); // the whsec_ prefix is optional
  });
});

describe("verifyStandardWebhook — rejection paths", () => {
  const headers = {
    id: SPEC_VECTOR.id,
    timestamp: SPEC_VECTOR.timestamp,
    signature: SPEC_VECTOR.signature,
  };

  test("tampered payload", () => {
    expect(
      verifyStandardWebhook(SPEC_SECRET, headers, '{"test": 999}', {
        nowMs: VECTOR_NOW_MS,
      }),
    ).toBe(false);
  });

  test("wrong signature bytes", () => {
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        {
          ...headers,
          signature: "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        },
        SPEC_VECTOR.payload,
        { nowMs: VECTOR_NOW_MS },
      ),
    ).toBe(false);
  });

  test("wrong secret", () => {
    expect(
      verifyStandardWebhook(
        "whsec_dGhlLXdyb25nLXNlY3JldC1lbnRpcmVseQ==",
        headers,
        SPEC_VECTOR.payload,
        { nowMs: VECTOR_NOW_MS },
      ),
    ).toBe(false);
  });
});

describe("verifyStandardWebhook — replay window", () => {
  const payload = '{"hello":"world"}';
  const nowMs = 1_700_000_000_000;
  const nowSec = nowMs / 1000;

  const delivery = (timestampSec: number) => {
    const timestamp = String(timestampSec);
    return {
      id: "msg_replay",
      timestamp,
      signature: sign(SPEC_SECRET, "msg_replay", timestamp, payload),
    };
  };

  test("timestamp inside the window is accepted", () => {
    expect(
      verifyStandardWebhook(SPEC_SECRET, delivery(nowSec - 200), payload, {
        nowMs,
      }),
    ).toBe(true);
  });

  test("timestamp too old is rejected even with a valid signature", () => {
    expect(
      verifyStandardWebhook(SPEC_SECRET, delivery(nowSec - 301), payload, {
        nowMs,
      }),
    ).toBe(false);
  });

  test("timestamp too far in the future is rejected", () => {
    expect(
      verifyStandardWebhook(SPEC_SECRET, delivery(nowSec + 301), payload, {
        nowMs,
      }),
    ).toBe(false);
  });

  test("custom tolerance widens/narrows the window", () => {
    expect(
      verifyStandardWebhook(SPEC_SECRET, delivery(nowSec - 500), payload, {
        nowMs,
        toleranceSec: 600,
      }),
    ).toBe(true);
    expect(
      verifyStandardWebhook(SPEC_SECRET, delivery(nowSec - 30), payload, {
        nowMs,
        toleranceSec: 10,
      }),
    ).toBe(false);
  });
});

describe("verifyStandardWebhook — multiple signatures in one header", () => {
  const payload = '{"n":1}';
  const nowMs = 1_700_000_000_000;
  const timestamp = String(nowMs / 1000);
  const valid = sign(SPEC_SECRET, "msg_multi", timestamp, payload);

  test("one valid entry among several is enough (key rotation)", () => {
    const header = [
      "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "v2,bm90LWEtcmVhbC1zaWduYXR1cmU=",
      valid,
    ].join(" ");
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_multi", timestamp, signature: header },
        payload,
        { nowMs },
      ),
    ).toBe(true);
  });

  test("all-invalid entries are rejected", () => {
    const header =
      "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= " +
      "v1,BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_multi", timestamp, signature: header },
        payload,
        { nowMs },
      ),
    ).toBe(false);
  });

  test("a valid MAC under a non-v1 version tag is not accepted", () => {
    const macOnly = valid.slice("v1,".length);
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_multi", timestamp, signature: `v2,${macOnly}` },
        payload,
        { nowMs },
      ),
    ).toBe(false);
  });
});

describe("verifyStandardWebhook — malformed input never throws", () => {
  const payload = "{}";
  const nowMs = 1_700_000_000_000;
  const timestamp = String(nowMs / 1000);
  const goodSig = sign(SPEC_SECRET, "msg_x", timestamp, payload);

  test("missing headers", () => {
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: null, timestamp, signature: goodSig },
        payload,
        { nowMs },
      ),
    ).toBe(false);
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_x", timestamp: null, signature: goodSig },
        payload,
        { nowMs },
      ),
    ).toBe(false);
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_x", timestamp, signature: undefined },
        payload,
        { nowMs },
      ),
    ).toBe(false);
  });

  test("non-numeric or fractional timestamp", () => {
    for (const bad of ["not-a-number", "16e9", "1700000000.5", "-1700000000"]) {
      expect(
        verifyStandardWebhook(
          SPEC_SECRET,
          { id: "msg_x", timestamp: bad, signature: goodSig },
          payload,
          { nowMs },
        ),
      ).toBe(false);
    }
  });

  test("signature entries without a version separator", () => {
    expect(
      verifyStandardWebhook(
        SPEC_SECRET,
        { id: "msg_x", timestamp, signature: "just-garbage no,comma-version" },
        payload,
        { nowMs },
      ),
    ).toBe(false);
  });

  test("secret that is not valid base64", () => {
    expect(
      verifyStandardWebhook(
        "whsec_!!!not-base64!!!",
        { id: "msg_x", timestamp, signature: goodSig },
        payload,
        { nowMs },
      ),
    ).toBe(false);
  });
});
