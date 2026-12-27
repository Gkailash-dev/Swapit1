import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { useAuth } from '../auth';
import { Empty, Spinner } from '../components/States';
import { savedGoogle } from '../google';
import { useTitle } from '../useTitle';

/** Where the backend sends the browser after Google sign-in. */
export default function GoogleCallback() {
  const { googleLogin } = useAuth();
  const navigate = useNavigate();
  const [answer] = useState(() => new URLSearchParams(window.location.hash.slice(1)));
  const [saved] = useState(savedGoogle);
  const [error, setError] = useState('');
  const sent = useRef(false);
  const code = answer.get('code');
  const valid = Boolean(code && saved && answer.get('state') === saved.state);
  useTitle('Signing in');

  useEffect(() => {
    // The code works only once, so never send it twice
    if (!valid || sent.current) return;
    sent.current = true;
    googleLogin(code)
      .then(() => navigate(saved.from, { replace: true }))
      .catch((e) => setError(e.message));
  }, [valid, code, saved, googleLogin, navigate]);

  if (valid && !error) return <Spinner />;
  return (
    <Empty title="Google sign-in didn’t finish">
      <p>{error || 'Please start again from the login page.'}</p>
      <Link className="btn" to="/login">Go to log in</Link>
    </Empty>
  );
}
