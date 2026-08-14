/**
 * Standard Webhooks signature verification
 * (https://www.standardwebhooks.com), pure TypeScript.
 *
 * The scheme: the sender HMAC-SHA256-signs `${id}.${timestamp}.${payload}`
 * with a shared secret and puts the base64 MAC in the `webhook-signature`
 * header as space-delimited `v1,<base64>` entries (several during key
 * rotation). The receiver recomputes the MAC, accepts if any `v1` entry
 * matches, and rejects timestamps outside a tolerance window to block
 * replays. Verified against the official spec test vector in
 * tests/standard-webhooks.test.ts.
 */
import { hmacSha256 } from "./hmac";
import { timingSafeEqual } from "./timing-safe";

/** Spec-recommended replay tolerance: five minutes either side of now. */
const DEFAULT_TOLERANCE_SEC = 300;

/** The three headers a Standard Webhooks delivery carries. */
export interface StandardWebhookHeaders {
  /** `webhook-id` header value. */
  id: string | null | undefined;
  /** `webhook-timestamp` header value (unix seconds). */
  timestamp: string | null | undefined;
  /** `webhook-signature` header value (space-delimited `v1,<base64>`). */
  signature: string | null | undefined;
}

export interface VerifyOptions {
  /** Replay window in seconds either side of now. Default 300. */
  toleranceSec?: number;
  /** Clock override in milliseconds since epoch (for tests). Default `Date.now()`. */
  nowMs?: number;
}

const base64Encode = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
};

const base64Decode = (encoded: string): Uint8Array => {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
};

/**
 * Verify a Standard Webhooks delivery.
 *
 * Returns `true` only when the timestamp is inside the replay window AND at
 * least one `v1` signature entry matches the recomputed MAC. Never throws:
 * malformed headers, timestamps, or secrets all verify as `false`.
 *
 * @param secret Shared signing secret, with or without the `whsec_` prefix.
 *   The remainder is base64-decoded per the spec before keying the HMAC.
 * @param headers The `webhook-id` / `webhook-timestamp` / `webhook-signature`
 *   header values (pass `request.headers.get(...)` results directly).
 * @param payload The raw request body, exactly as received.
 */
export function verifyStandardWebhook(
  secret: string,
  headers: StandardWebhookHeaders,
  payload: string,
  options: VerifyOptions = {},
): boolean {
  const { id, timestamp, signature } = headers;
  if (!id || !timestamp || !signature) return false;

  // Replay defense: the timestamp must be a plain integer within tolerance.
  if (!/^\d+$/.test(timestamp)) return false;
  const timestampSec = Number(timestamp);
  const nowSec = (options.nowMs ?? Date.now()) / 1000;
  const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  if (Math.abs(nowSec - timestampSec) > toleranceSec) return false;

  let key: Uint8Array;
  try {
    const encodedKey = secret.startsWith("whsec_")
      ? secret.slice("whsec_".length)
      : secret;
    key = base64Decode(encodedKey);
  } catch {
    return false; // secret is not valid base64
  }

  const expected = base64Encode(hmacSha256(key, `${id}.${timestamp}.${payload}`));

  // The header may carry several entries (key rotation); accept if any
  // well-formed v1 entry matches.
  return signature.split(" ").some((entry) => {
    const separator = entry.indexOf(",");
    if (separator < 0) return false;
    const version = entry.slice(0, separator);
    const candidate = entry.slice(separator + 1);
    return version === "v1" && timingSafeEqual(candidate, expected);
  });
}
