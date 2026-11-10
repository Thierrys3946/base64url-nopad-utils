// Public surface for base64url-nopad-utils.
//
// Re-exporting from core.js keeps the public API in one obvious place and
// lets tests import either the barrel or the concrete module without
// guessing which is canonical.
export { encode, decode, encodeString, decodeString, Base64UrlError } from './core.js';
