# edge-webhooks

Dependency-free SHA-256, HMAC-SHA256, timing-safe comparison, and
[Standard Webhooks](https://www.standardwebhooks.com) signature verification
in pure TypeScript.

## Why it exists

Most webhook verification snippets assume `node:crypto` or at least
`crypto.subtle`. Some runtimes have neither: database-embedded mutation
runtimes and other restricted edge/serverless sandboxes expose plain
JavaScript and little else — yet that is exactly where a webhook's signature
must be checked, *before* anything is written.

This library is the escape hatch: FIPS 180-4 SHA-256, RFC 2104 HMAC, a
timing-safe comparator, and a Standard Webhooks verifier, all synchronous,
all in plain TypeScript, with zero runtime dependencies. The only platform
requirements are `TextEncoder`, `DataView`, and `atob`/`btoa` — available
everywhere from browsers to the most locked-down edge runtimes.

If your runtime *does* have `crypto.subtle`, prefer it — this exists for the
runtimes that don't.

## Install

```sh
npm install edge-webhooks
```

## Usage

```ts
import { verifyStandardWebhook } from "edge-webhooks";

const ok = verifyStandardWebhook(
  process.env.WEBHOOK_SECRET, // "whsec_..." (prefix optional)
  {
    id: request.headers.get("webhook-id"),
    timestamp: request.headers.get("webhook-timestamp"),
    signature: request.headers.get("webhook-signature"),
  },
  rawBody, // the body exactly as received — do not re-serialize
);
if (!ok) return new Response("invalid signature", { status: 401 });
```

The primitives are exported too:

```ts
import { sha256Hex, hmacSha256Hex, timingSafeEqual } from "edge-webhooks";

sha256Hex("abc");                 // "ba7816bf..."
hmacSha256Hex("key", "message");  // hex MAC
timingSafeEqual(given, expected); // boolean, constant-time comparison
```

## Design notes

**Timing safety.** `timingSafeEqual` never compares the raw inputs. Both are
hashed to fixed 32-byte SHA-256 digests first, and the digests are compared
in full with an XOR accumulator. The comparison's duration is therefore
independent of both the position of the first difference *and* the relative
lengths of the inputs — neither the length nor a prefix of the expected value
leaks through timing.

**Replay window.** `verifyStandardWebhook` rejects any delivery whose
`webhook-timestamp` is more than `toleranceSec` (default 300 s, per the spec)
away from now — in either direction — even when the signature itself is
valid. `nowMs` is injectable for deterministic tests.

**Robustness.** The verifier never throws: missing headers, malformed
timestamps, invalid base64, and unknown signature versions all verify as
`false`. Multiple space-separated `v1,<base64>` entries (key rotation) are
supported; one valid entry is enough.

## Test-vector provenance

- **SHA-256** — NIST FIPS 180-4 vectors: empty string, `"abc"`, the
  two-block message, and the one-million-`a` long-message vector, plus
  block-boundary cases cross-checked against `node:crypto`.
- **HMAC-SHA256** — RFC 4231 test cases 1-4, plus 6 and 7 (keys larger than
  the block size).
- **Standard Webhooks** — the official public test vector from the spec
  (the `whsec_MfKQ...` secret is published in the spec itself; it is not a
  real credential, though secret scanners may flag it).

## Development

```sh
bun install
bun run typecheck && bun run lint && bun run test
```

## License

MIT © 2026 Andréas Bodin
