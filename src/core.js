// Base64url encoding without padding, per RFC 4648 section 5.
//
// The base64url alphabet replaces '+' with '-' and '/' with '_'. Padding ('=')
// is omitted entirely. This is the shape JWT/JWS/JWE require for the header and
// payload segments, and the shape most URL-safe token formats want.
//
// Design choice: `decode` is strict. It rejects padded input, standard-alphabet
// characters, and any character outside the base64url alphabet. A permissive
// decoder that silently accepts '=' or '+' invites round-trip bugs where a
// token produced by one library is accepted here but rejected elsewhere. If a
// caller has padded input they must strip it themselves; that is a one-liner
// and keeps the failure mode loud.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// Reverse lookup table: byte value -> 6-bit value, or -1 when not in alphabet.
// Built once at module load so hot paths avoid a Map lookup per character.
const LOOKUP = new Int8Array(256).fill(-1);
for (let i = 0; i < ALPHABET.length; i += 1) {
  LOOKUP[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Error thrown for any malformed input to {@link decode} or {@link decodeString}.
 *
 * A dedicated class lets callers distinguish "this is not base64url" from
 * unrelated runtime errors without string matching on the message.
 */
export class Base64UrlError extends Error {
  constructor(message) {
    super(message);
    this.name = 'Base64UrlError';
  }
}

/**
 * Encode bytes as unpadded base64url.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function encode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('encode expects a Uint8Array');
  }

  let out = '';
  const len = bytes.length;
  let i = 0;

  // Process complete 3-byte groups: 3 bytes -> 4 characters.
  for (; i + 3 <= len; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += ALPHABET[(n >>> 18) & 0x3f];
    out += ALPHABET[(n >>> 12) & 0x3f];
    out += ALPHABET[(n >>> 6) & 0x3f];
    out += ALPHABET[n & 0x3f];
  }

  // Trailing 1 byte -> 2 characters (low 4 bits of the second char are zero).
  if (len - i === 1) {
    const n = bytes[i];
    out += ALPHABET[(n >>> 2) & 0x3f];
    out += ALPHABET[(n << 4) & 0x3f];
  } else if (len - i === 2) {
    // Trailing 2 bytes -> 3 characters.
    const n = (bytes[i] << 8) | bytes[i + 1];
    out += ALPHABET[(n >>> 10) & 0x3f];
    out += ALPHABET[(n >>> 4) & 0x3f];
    out += ALPHABET[(n << 2) & 0x3f];
  }

  return out;
}

/**
 * Decode an unpadded base64url string into bytes.
 *
 * Rejects: padding, whitespace, standard-alphabet characters, and lengths that
 * are impossible for base64 (length % 4 === 1). Also rejects non-canonical
 * trailing bits, so every accepted string has exactly one valid re-encoding.
 *
 * @param {string} text
 * @returns {Uint8Array}
 */
export function decode(text) {
  if (typeof text !== 'string') {
    throw new TypeError('decode expects a string');
  }

  const len = text.length;
  if (len === 0) {
    return new Uint8Array(0);
  }

  // A base64 group is 4 characters. A remainder of 1 is never valid because
  // one character carries only 6 bits, less than a single byte.
  const rem = len % 4;
  if (rem === 1) {
    throw new Base64UrlError('invalid base64url length: remainder 1 is impossible');
  }

  // Number of output bytes: floor(len * 6 / 8), which equals
  // (len / 4) * 3 minus the partial group's unused bytes.
  const fullGroups = (len - rem) / 4;
  const outLen = fullGroups * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);

  let outPos = 0;
  let i = 0;

  for (; i + 4 <= len; i += 4) {
    const a = LOOKUP[text.charCodeAt(i)];
    const b = LOOKUP[text.charCodeAt(i + 1)];
    const c = LOOKUP[text.charCodeAt(i + 2)];
    const d = LOOKUP[text.charCodeAt(i + 3)];
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Base64UrlError(`invalid base64url character at index ${i + (a < 0 ? 0 : b < 0 ? 1 : c < 0 ? 2 : 3)}`);
    }
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    out[outPos++] = (n >>> 16) & 0xff;
    out[outPos++] = (n >>> 8) & 0xff;
    out[outPos++] = n & 0xff;
  }

  if (rem === 2) {
    const a = LOOKUP[text.charCodeAt(i)];
    const b = LOOKUP[text.charCodeAt(i + 1)];
    if (a < 0) throw new Base64UrlError(`invalid base64url character at index ${i}`);
    if (b < 0) throw new Base64UrlError(`invalid base64url character at index ${i + 1}`);
    // The second character contributes only its top 2 bits; the low 4 bits
    // must be zero, otherwise the input is not a canonical encoding.
    if ((b & 0x0f) !== 0) {
      throw new Base64UrlError('non-canonical trailing bits');
    }
    out[outPos++] = ((a << 2) | (b >>> 4)) & 0xff;
  } else if (rem === 3) {
    const a = LOOKUP[text.charCodeAt(i)];
    const b = LOOKUP[text.charCodeAt(i + 1)];
    const c = LOOKUP[text.charCodeAt(i + 2)];
    if (a < 0) throw new Base64UrlError(`invalid base64url character at index ${i}`);
    if (b < 0) throw new Base64UrlError(`invalid base64url character at index ${i + 1}`);
    if (c < 0) throw new Base64UrlError(`invalid base64url character at index ${i + 2}`);
    // The third character contributes only its top 4 bits; the low 2 bits
    // must be zero for a canonical encoding.
    if ((c & 0x03) !== 0) {
      throw new Base64UrlError('non-canonical trailing bits');
    }
    const n = (a << 12) | (b << 6) | c;
    out[outPos++] = (n >>> 10) & 0xff;
    out[outPos++] = (n >>> 2) & 0xff;
  }

  return out;
}

/**
 * Encode a UTF-8 string. Convenience wrapper that encodes with TextEncoder
 * first; TextEncoder is a standard global in Node and browsers.
 *
 * @param {string} text
 * @returns {string}
 */
export function encodeString(text) {
  if (typeof text !== 'string') {
    throw new TypeError('encodeString expects a string');
  }
  return encode(new TextEncoder().encode(text));
}

/**
 * Decode base64url into a UTF-8 string.
 *
 * Uses a fatal TextDecoder so invalid UTF-8 byte sequences raise rather than
 * being silently replaced with U+FFFD. Silent replacement hides corruption,
 * which matters for token payloads.
 *
 * @param {string} text
 * @returns {string}
 */
export function decodeString(text) {
  const bytes = decode(text);
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}
