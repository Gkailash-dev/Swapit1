import Constants from 'expo-constants';
import { Platform } from 'react-native';

// Set EXPO_PUBLIC_API_URL to use a deployed backend. Otherwise the app talks to port 8080
// on the computer that is running Expo.
function defaultUrl() {
  if (Platform.OS === 'web') return `http://${window.location.hostname}:8080`;
  const host = Constants.expoConfig?.hostUri?.split(':')[0];
  return `http://${host || 'localhost'}:8080`;
}

export const API_URL = (process.env.EXPO_PUBLIC_API_URL || defaultUrl()).replace(/\/$/, '');

let token = null;
let onUnauthorized = () => {};

export function setToken(value) {
  token = value;
}

export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler;
}

// XMLHttpRequest rather than fetch: on phones it can upload a file straight from its uri
export function request(path, { method = 'GET', json, form } = {}) {
  return new Promise((resolve, reject) => {
    const sentToken = token;
    const xhr = new XMLHttpRequest();
    xhr.open(method, `${API_URL}/api/v1${path}`);
    xhr.timeout = 60000;
    if (sentToken) xhr.setRequestHeader('Authorization', `Bearer ${sentToken}`);
    if (json) xhr.setRequestHeader('Content-Type', 'application/json');
    const unreachable = () => reject(new Error(`Cannot reach the server at ${API_URL}`));
    xhr.onerror = unreachable;
    xhr.ontimeout = unreachable;
    xhr.onload = () => {
      let body = null;
      try {
        body = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        // Not JSON, for example an HTML error page
      }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(body);
      // The saved login has expired or been removed
      if (xhr.status === 401 && sentToken) onUnauthorized();
      reject(new Error(body?.message || `Request failed (${xhr.status})`));
    };
    xhr.send(form ?? (json ? JSON.stringify(json) : null));
  });
}
