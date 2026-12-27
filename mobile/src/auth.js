import { createContext, useContext, useEffect, useState } from 'react';

import { request, setToken, setUnauthorizedHandler } from './api';
import { loadToken, saveToken } from './storage';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);

  async function clear() {
    setToken(null);
    setUser(null);
    await saveToken(null);
  }

  async function start(session) {
    setToken(session.token);
    await saveToken(session.token);
    setUser(session.user);
  }

  useEffect(() => {
    setUnauthorizedHandler(clear);
    (async () => {
      try {
        const saved = await loadToken();
        if (saved) {
          setToken(saved);
          setUser(await request('/me'));
        }
      } catch {
        // Offline or expired: start logged out
      } finally {
        setReady(true);
      }
    })();
  }, []);

  const value = {
    user,
    ready,
    login: async (username, password) =>
      start(await request('/auth/login', { method: 'POST', json: { username, password } })),
    register: async (username, email, password) =>
      start(await request('/auth/register', { method: 'POST', json: { username, email, password } })),
    logout: async () => {
      try {
        await request('/auth/logout', { method: 'POST' });
      } finally {
        await clear();
      }
    },
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
