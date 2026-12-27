import { useState } from 'react';
import { Link, Navigate, useLocation } from 'react-router-dom';

import { useAuth } from '../auth';
import { ErrorText } from '../components';

export default function AuthPage({ register: isRegister = false }) {
  const { user, login, register } = useAuth();
  const location = useLocation();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const from = location.state?.from || '/';

  if (user) return <Navigate to={from} replace />;

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await (isRegister ? register : login)(Object.fromEntries(new FormData(event.target)));
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  return (
    <form className="panel narrow" onSubmit={submit}>
      <h1>{isRegister ? 'Create account' : 'Log in'}</h1>
      <label>Username<input name="username" autoComplete="username" required /></label>
      {isRegister && <label>Email<input name="email" type="email" autoComplete="email" required /></label>}
      <label>
        Password
        <input name="password" type="password" autoComplete={isRegister ? 'new-password' : 'current-password'} required />
      </label>
      <ErrorText>{error}</ErrorText>
      <button className="button" disabled={busy}>{busy ? 'Please wait…' : isRegister ? 'Create account' : 'Log in'}</button>
      <p className="muted">
        {isRegister ? 'Already registered? ' : 'New here? '}
        <Link to={isRegister ? '/login' : '/register'} state={location.state}>{isRegister ? 'Log in' : 'Create an account'}</Link>
      </p>
    </form>
  );
}
