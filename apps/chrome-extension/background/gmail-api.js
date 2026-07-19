'use strict';

// Fetches the full RFC 822 message, base64url-encoded, from the Gmail REST API.
// HTTP errors carry the status in err.code: 401 lets callers refresh the token
// and retry; the service worker uses other codes to classify transient
// failures (429/5xx) for the inline-icon retry pass.
export async function fetchRawMessage(messageId, token) {
  const url =
    'https://gmail.googleapis.com/gmail/v1/users/me/messages/' +
    encodeURIComponent(messageId) +
    '?format=raw';
  const res = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
  if (res.status === 401) {
    const err = new Error('Gmail API: 401 Unauthorized');
    err.code = 401;
    throw err;
  }
  if (!res.ok) {
    const err = new Error('Gmail API error: ' + res.status);
    err.code = res.status;
    throw err;
  }
  const data = await res.json();
  return data.raw;
}

// Maps a thread ID to the ID of its newest message.
export async function fetchLatestMessageId(threadId, token) {
  const url =
    'https://gmail.googleapis.com/gmail/v1/users/me/threads/' +
    encodeURIComponent(threadId) +
    '?format=minimal';
  const res = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
  if (res.status === 401) {
    const err = new Error('Gmail API: 401 Unauthorized');
    err.code = 401;
    throw err;
  }
  if (!res.ok) {
    const err = new Error('Gmail API error: ' + res.status);
    err.code = res.status;
    throw err;
  }
  const data = await res.json();
  const messages = data.messages || [];
  if (messages.length === 0) throw new Error('Thread contains no messages');
  return messages[messages.length - 1].id;
}
