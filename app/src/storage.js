import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';

const KEY = 'swapit_token';
const web = Platform.OS === 'web';

export async function loadToken() {
  return web ? window.localStorage.getItem(KEY) : SecureStore.getItemAsync(KEY);
}

export async function saveToken(token) {
  if (web) {
    token ? window.localStorage.setItem(KEY, token) : window.localStorage.removeItem(KEY);
  } else if (token) {
    await SecureStore.setItemAsync(KEY, token);
  } else {
    await SecureStore.deleteItemAsync(KEY);
  }
}
