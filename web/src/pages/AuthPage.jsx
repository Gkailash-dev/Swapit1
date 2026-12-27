import { useState } from 'react';
import { Link, Navigate, useLocation } from 'react-router-dom';

import { useAuth } from '../auth';
import { FormError } from '../components/States';
import { useTitle } from '../useTitle';

export default function AuthPage({ register: isRegister = false }) {
  const { user, login, register } = useAuth();
  const location = useLocation();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);
  const from = location.state?.from || '/';
  useTitle(isRegister ? 'Join' : 'Log in');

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
    <div className="auth">
      <aside className="auth-art">
        <h2>{isRegister ? 'Your clutter is someone’s find.' : 'Good to see you again.'}</h2>
        <ul>
          <li>List an item in under a minute</li>
          <li>Buyers contact you directly</li>
          <li>Edit or remove it whenever you like</li>
        </ul>
      </aside>
      <form className="panel" onSubmit={submit}>
        <h1>{isRegister ? 'Join SwapIt' : 'Log in'}</h1>
        <label className="field"><span>Username</span><input name="username" autoComplete="username" required /></label>
        {isRegister && <label className="field"><span>Email</span><input name="email" type="email" autoComplete="email" required /></label>}
        <label className="field">
          <span>Password</span>
          <input name="password" type={show ? 'text' : 'password'} autoComplete={isRegister ? 'new-password' : 'current-password'} required />
        </label>
        <label className="check">
          <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} />
          Show password
        </label>
        <FormError>{error}</FormError>
        <button className="btn wide" disabled={busy}>{busy ? 'Please wait…' : isRegister ? 'Create account' : 'Log in'}</button>
        <p className="meta">
          {isRegister ? 'Already registered?' : 'New here?'}{' '}
          <Link to={isRegister ? '/login' : '/register'} state={location.state}>{isRegister ? 'Log in' : 'Create an account'}</Link>
        </p>
      </form>
    </div>
  );
}
