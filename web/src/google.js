import { API_URL } from './api';

const KEY = 'swapit_google';

// The random state proves that the answer belongs to a sign-in started in this tab
export function startGoogle(from) {
  const state = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
  sessionStorage.setItem(KEY, JSON.stringify({ state, from }));
  window.location.assign(`${API_URL}/web/google?state=${state}`);
}

export const savedGoogle = () => JSON.parse(sessionStorage.getItem(KEY) || 'null');
