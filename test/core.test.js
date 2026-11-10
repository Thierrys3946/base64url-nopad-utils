import test from 'node:test';
import assert from 'node:assert/strict';

import {
  encode,
  decode,
  encodeString,
  decodeString,
  Base64UrlError,
} from '../src/index.js';

// RFC 4648 section 10 test vectors, with padding stripped and the alphabet
// translated to base64url. These are the canonical round-trip cases.
const RFC_VECTORS = [
  ['', ''],
  ['f', 'Zg'],
  ['fo', 'Zm8'],
  ['foo', 'Zm9v'],
  ['foob', 'Zm9vYg'],
  ['fooba', 'Zm9vYmE'],
  ['foobar', 'Zm9vYmFy'],
];

test('encode matches RFC 4648 vectors without padding', () => {
  for (const [input, expected] of RFC_VECTORS) {
    const bytes = new TextEncoder().encode(input);
    assert.equal(encode(bytes), expected);
  }
});

test('decode matches RFC 4648 vectors', () => {
  for (const [expected, input] of RFC_VECTORS) {
    const bytes = decode(input);
    assert.equal(new TextDecoder().decode(bytes), expected);
  }
});

test('round-trips arbitrary bytes', () => {
  const bytes = new Uint8Array(256);
  for (let i = 0; i < 256; i += 1) bytes[i] = i;
  const encoded = encode(bytes);
  const decoded = decode(encoded);
  assert.deepEqual(Array.from(decoded), Array.from(bytes));
});

test('uses the URL-safe alphabet for bytes that would be + and /', () => {
  // 0xfb 0xff produces '-' and '_' in base64url; '+' and '/' in standard base64.
  const bytes = new Uint8Array([0xfb, 0xff, 0xbf]);
  const encoded = encode(bytes);
  assert.ok(!encoded.includes('+'), 'must not contain +');
  assert.ok(!encoded.includes('/'), 'must not contain /');
  assert.ok(encoded.includes('-') || encoded.includes('_'));
});

test('never emits padding', () => {
  for (let len = 0; len < 8; len += 1) {
    const bytes = new Uint8Array(len).fill(0xff);
    assert.ok(!encode(bytes).includes('='));
  }
});

test('rejects padded input', () => {
  assert.throws(() => decode('Zg=='), Base64UrlError);
  assert.throws(() => decode('Zm8='), Base64UrlError);
});

test('rejects standard-alphabet characters', () => {
  assert.throws(() => decode('ab+d'), Base64UrlError);
  assert.throws(() => decode('ab/d'), Base64UrlError);
});

test('rejects whitespace and other junk', () => {
  assert.throws(() => decode('Zm 9v'), Base64UrlError);
  assert.throws(() => decode('Zm9v\n'), Base64UrlError);
  assert.throws(() => decode('Zm9v!'), Base64UrlError);
});

test('rejects lengths with remainder 1', () => {
  assert.throws(() => decode('Z'), Base64UrlError);
  assert.throws(() => decode('Zm9vZ'), Base64UrlError);
});

test('rejects non-canonical trailing bits', () => {
  // 'Zh' decodes 'f' but the second char's low 4 bits are non-zero.
  assert.throws(() => decode('Zh'), Base64UrlError);
  // 'Zm9' would be canonical for 'fo'; 'Zm-' sets low 2 bits of the third char.
  assert.throws(() => decode('Zm-'), Base64UrlError);
});

test('empty input decodes to empty bytes', () => {
  assert.deepEqual(Array.from(decode('')), []);
  assert.equal(encode(new Uint8Array(0)), '');
});

test('encodeString and decodeString round-trip UTF-8', () => {
  const samples = ['', 'hello', '\u00e9\u00e8\u00ea', '\u4f60\u597d', '\ud83d\ude00 emoji'];
  for (const s of samples) {
    assert.equal(decodeString(encodeString(s)), s);
  }
});

test('decodeString rejects invalid UTF-8', () => {
  // 0xff is never a valid UTF-8 lead byte.
  assert.throws(() => decodeString('_w'));
});

test('type guards reject the wrong input types', () => {
  assert.throws(() => encode('not bytes'), TypeError);
  assert.throws(() => decode(123), TypeError);
  assert.throws(() => encodeString(new Uint8Array(1)), TypeError);
});
