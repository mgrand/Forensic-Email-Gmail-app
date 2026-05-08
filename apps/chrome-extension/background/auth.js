'use strict';

export function getAuthToken(interactive) {
  return new Promise((resolve, reject) => {
    chrome.identity.getAuthToken({ interactive }, (token) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(token || null);
      }
    });
  });
}

export async function fetchUserEmail(token) {
  const res = await fetch(
    'https://gmail.googleapis.com/gmail/v1/users/me/profile',
    { headers: { Authorization: 'Bearer ' + token } }
  );
  if (!res.ok) throw new Error('Profile fetch failed (' + res.status + ')');
  const profile = await res.json();
  return profile.emailAddress || null;
}

export function removeToken(token) {
  return new Promise((resolve) => {
    chrome.identity.removeCachedAuthToken({ token }, resolve);
  });
}

export async function getStatus() {
  let token;
  try {
    token = await getAuthToken(false);
  } catch {
    return { status: 'signed_out' };
  }
  if (!token) return { status: 'signed_out' };
  try {
    const email = await fetchUserEmail(token);
    return { status: 'signed_in', email };
  } catch {
    return { status: 'signed_out' };
  }
}
