# base64url-nopad-utils

Encodes and decodes bytes with the base64url alphabet, without padding, for JWT payloads and other URL-safe token formats.

```js
import { encodeString, decodeString } from 'base64url-nopad-utils';

const token = encodeString('{"sub":"1234567890"}');
// 'eyJzdWIiOiIxMjM0NTY3ODkwIn0'

decodeString(token);
// '{"sub":"1234567890"}'
```

Lower-level byte API:

```js
import { encode, decode } from 'base64url-nopad-utils';

const bytes = new Uint8Array([0xfb, 0xff, 0xbf]);
const text = encode(bytes);      // contains '-' and '_', never '+' or '/'
const back = decode(text);       // Uint8Array of the same three bytes
```

## Why this exists

The standard `btoa`/`atob` pair and Node's `Buffer` both default to the padded, standard-alphabet form of base64. JWT and JWS specify base64url without padding, so a token built with the standard form is rejected by compliant verifiers, and a token produced by a compliant signer fails to decode with `atob` unless you strip padding and translate two characters first. This library does the translation in one place and never emits or accepts `=`.

The trade-off is strictness. `decode` rejects padded input, standard-alphabet characters, whitespace, and non-canonical trailing bits rather than silently accepting them. A permissive decoder makes round-trip bugs invisible: a token that one library accepts and another rejects is worse than an immediate error. If you have padded input, strip the `=` yourself before calling `decode`; it is a one-line fix and keeps the failure mode loud.

## API

- `encode(bytes: Uint8Array): string` — unpadded base64url.
- `decode(text: string): Uint8Array` — throws `Base64UrlError` on malformed input.
- `encodeString(text: string): string` — UTF-8 encode, then `encode`.
- `decodeString(text: string): string` — `decode`, then UTF-8 decode with a fatal decoder, so invalid UTF-8 throws instead of producing replacement characters.
- `Base64UrlError` — subclass of `Error`, thrown for malformed base64url input.

## The awkward edge

A base64 string of length `n % 4 === 1` cannot represent any byte sequence, because one character carries 6 bits and a byte needs 8. `decode` throws for those lengths. The subtler case is non-canonical trailing bits: `'Zh'` and `'Zm9'`-style inputs decode to the right bytes if you ignore the unused low bits, but they re-encode to a different string. `decode` rejects them so that every accepted input has exactly one valid encoding.

## Performance

The window keeps a bounded buffer, so `push` is constant time and memory does not
grow with the length of the stream. `peak` and `trough` are linear in the window
size, which is the trade that keeps `push` cheap.

## Design notes

The window stores values eagerly rather than keeping running aggregates. Running
sums drift with floating point over long streams, and recomputing from a small
buffer is cheap enough that the drift is not worth the speed.

