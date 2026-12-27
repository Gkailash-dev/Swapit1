import { useState } from 'react';
import { Link, Navigate, useLocation, useSearchParams } from 'react-router-dom';

import { useAuth } from '../auth';
import { FormError } from '../components/States';
import { startGoogle } from '../google';
import { useTitle } from '../useTitle';

const GoogleMark = () => (
  <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
    <path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9.1 3.6l6.8-6.8C35.8 2.4 30.3 0 24 0 14.6 0 6.5 5.4 2.6 13.2l7.9 6.2C12.4 13.7 17.7 9.5 24 9.5z" />
    <path fill="#4285F4" d="M47 24.6c0-1.6-.2-3.1-.4-4.6H24v9h12.9c-.6 3-2.3 5.5-4.8 7.2l7.7 6C44.4 38 47 31.9 47 24.6z" />
    <path fill="#FBBC05" d="M10.5 28.6c-.5-1.5-.8-3-.8-4.6s.3-3.1.8-4.6l-7.9-6.2C1 16.5 0 20.1 0 24s1 7.5 2.6 10.8l7.9-6.2z" />
    <path fill="#34A853" d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.7-6c-2.2 1.5-5 2.3-8.2 2.3-6.3 0-11.6-4.200-13.5-9.9l-7.9 6.200C6.5 42.6 14.6 48 24 48z" />
  </svg>
);

export default function AuthPage({ register: isRegister = false }) {
  const { user, login, register } = useAuth();
  const location = useLocation();
  const [params] = useSearchParams();
  const [error, setError] = useState(() => (params.get('error') === 'google' ? 'Google sign-in failed. Please try again.' : ''));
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
        <button type="button" className="btn google wide" onClick={() => startGoogle(from)}>
          <GoogleMark />
          Continue with Google
        </button>
        <p className="or"><span>or use a password</span></p>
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
