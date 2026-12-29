import { createContext, useContext, useEffect, useState } from 'react';

import { getToken, request, setToken, setUnauthorizedHandler } from './api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  // Nothing to wait for when there is no saved login
  const [ready, setReady] = useState(() => !getToken());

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
    if (!getToken()) return;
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
    googleLogin: async (code) => start(await request('/auth/google', { method: 'POST', json: { code } })),
    update: setUser,
    changePassword: async (json) => start(await request('/me/password', { method: 'PUT', json })),
    logout: () => request('/auth/logout', { method: 'POST' }).catch(() => {}).finally(clear),
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
