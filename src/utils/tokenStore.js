// In-memory access token store. Never persists JWTs to localStorage or sessionStorage.
let accessToken = null;

export function getAccessToken() {
  return accessToken;
}

export function setAccessToken(token) {
  accessToken = typeof token === 'string' && token.trim() ? token.trim() : null;
}

export function clearAccessToken() {
  accessToken = null;
}
