import { useState } from 'react';

import { request } from '../api';
import { useAuth } from '../auth';
import { FormError } from '../components/States';
import { useFeedback } from '../feedback';
import { useTitle } from '../useTitle';

export default function Profile() {
  const { user, update, changePassword } = useAuth();
  const { toast } = useFeedback();
  const [error, setError] = useState('');
  const [passwordError, setPasswordError] = useState('');
  useTitle('My profile');

  async function save(event) {
    event.preventDefault();
    setError('');
    try {
      update(await request('/me', { method: 'PUT', json: Object.fromEntries(new FormData(event.target)) }));
      toast('Profile saved');
    } catch (e) {
      setError(e.message);
    }
  }

  async function savePassword(event) {
    event.preventDefault();
    const form = event.target;
    setPasswordError('');
    try {
      await changePassword(Object.fromEntries(new FormData(form)));
      form.reset();
      toast('Password changed');
    } catch (e) {
      setPasswordError(e.message);
    }
  }

  return (
    <div className="profile">
      <form className="panel" onSubmit={save}>
        <h1>My profile</h1>
        <p className="meta">Username: {user.username}</p>
        <label className="field"><span>Your name</span><input name="displayName" maxLength={50} defaultValue={user.displayName ?? ''} autoComplete="name" /></label>
        <label className="field"><span>Phone number</span><input name="phone" type="tel" pattern="[0-9]{10}" title="10 digits" defaultValue={user.phone ?? ''} autoComplete="tel-national" /></label>
        <label className="field">
          <span>Email</span>
          <input name="email" type="email" required readOnly={!user.hasPassword} defaultValue={user.email ?? ''} autoComplete="email" />
        </label>
        <FormError>{error}</FormError>
        <button className="btn wide">Save profile</button>
      </form>

      {user.hasPassword ? (
        <form className="panel" onSubmit={savePassword}>
          <h2>Change password</h2>
          <label className="field"><span>Current password</span><input name="current" type="password" autoComplete="current-password" required /></label>
          <label className="field"><span>New password</span><input name="next" type="password" minLength={6} autoComplete="new-password" required /></label>
          <FormError>{passwordError}</FormError>
          <button className="btn ghost wide">Change password</button>
        </form>
      ) : (
        <p className="meta">You sign in with Google, so there is no password to change.</p>
      )}
    </div>
  );
}
