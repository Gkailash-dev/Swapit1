import { useState } from 'react';

import { useAuth } from '../auth';
import { Button, ErrorText, Field, Form } from '../ui';

export default function RegisterScreen() {
  const { register } = useAuth();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (!username.trim() || !email.trim() || !password) return setError('Please fill in all fields');
    setBusy(true);
    setError('');
    try {
      await register(username.trim(), email.trim(), password);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  return (
    <Form>
      <Field label="Username" value={username} onChangeText={setUsername} />
      <Field label="Email" value={email} onChangeText={setEmail} keyboardType="email-address" />
      <Field label="Password" value={password} onChangeText={setPassword} secureTextEntry />
      <ErrorText>{error}</ErrorText>
      <Button title={busy ? 'Creating…' : 'Create account'} onPress={submit} disabled={busy} />
    </Form>
  );
}
