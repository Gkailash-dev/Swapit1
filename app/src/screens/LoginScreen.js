import { useState } from 'react';

import { useAuth } from '../auth';
import { Button, ErrorText, Field, Form } from '../ui';

export default function LoginScreen() {
  const { login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (!username.trim() || !password) return setError('Please fill in all fields');
    setBusy(true);
    setError('');
    try {
      // On success this screen is removed and the product list is shown
      await login(username.trim(), password);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  return (
    <Form>
      <Field label="Username" value={username} onChangeText={setUsername} />
      <Field label="Password" value={password} onChangeText={setPassword} secureTextEntry onSubmitEditing={submit} />
      <ErrorText>{error}</ErrorText>
      <Button title={busy ? 'Logging in…' : 'Log in'} onPress={submit} disabled={busy} />
    </Form>
  );
}
