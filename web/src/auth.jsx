import { createContext, useContext, useEffect, useState } from 'react';

import { getToken, request, setToken, setUnauthorizedHandler } from './api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);

  function clear() {
    setToken(null);
    setUser(null);
  }

  function start(session) {
    setToken(session.token);
    setUser(session.user);
  }

  useEffect(() => {
    setUnauthorizedHandler(clear);
    if (!getToken()) {
      setReady(true);
      return;
    }
    request('/me')
      .then(setUser)
      .catch(() => {})
      .finally(() => setReady(true));
  }, []);

  const value = {
    user,
    ready,
    login: async (json) => start(await request('/auth/login', { method: 'POST', json })),
    register: async (json) => start(await request('/auth/register', { method: 'POST', json })),
    logout: () => request('/auth/logout', { method: 'POST' }).catch(() => {}).finally(clear),
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
