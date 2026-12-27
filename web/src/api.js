// Set VITE_API_URL when the backend is deployed somewhere else
export const API_URL = (import.meta.env.VITE_API_URL || `http://${window.location.hostname}:8080`).replace(/\/$/, '');

const KEY = 'swapit_token';
export const getToken = () => localStorage.getItem(KEY);
export const setToken = (token) => (token ? localStorage.setItem(KEY, token) : localStorage.removeItem(KEY));

let onUnauthorized = () => {};
export const setUnauthorizedHandler = (handler) => {
  onUnauthorized = handler;
};

export async function request(path, { method = 'GET', json, form } = {}) {
  const token = getToken();
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (json) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(`${API_URL}/api/v1${path}`, { method, headers, body: form ?? (json && JSON.stringify(json)) });
  } catch {
    throw new Error(`Cannot reach the server at ${API_URL}`);
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    // The saved login has expired or been removed
    if (response.status === 401 && token) onUnauthorized();
    throw new Error(body?.message || `Request failed (${response.status})`);
  }
  return body;
}
