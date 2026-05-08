'use strict';

import PostalMime from 'postal-mime';

// Decodes a base64url-encoded RFC 822 message and parses it with postal-mime.
export async function parseRawMessage(rawBase64url) {
  const base64 = rawBase64url.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return PostalMime.parse(bytes.buffer);
}
