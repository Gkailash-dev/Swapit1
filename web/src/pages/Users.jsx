import { useState } from 'react';

import { request } from '../api';
import { useAuth } from '../auth';
import { ErrorState, FormError, Spinner } from '../components/States';
import { useFeedback } from '../feedback';
import { initial } from '../format';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

export default function Users() {
  const { user } = useAuth();
  const { toast, confirm } = useFeedback();
  const { data, error, load } = useLoad('/admin/users');
  const [query, setQuery] = useState('');
  const [failed, setFailed] = useState('');
  useTitle('Users');

  async function remove(target) {
    const yes = await confirm({ title: 'Delete this user?', body: `${target.username} will no longer be able to log in.`, action: 'Delete' });
    if (!yes) return;
    try {
      await request(`/admin/users/${target.id}`, { method: 'DELETE' });
      toast('User deleted');
      load();
    } catch (e) {
      setFailed(e.message);
    }
  }

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return <Spinner />;

  const wanted = query.trim().toLowerCase();
  const shown = data.filter((u) => `${u.username} ${u.email}`.toLowerCase().includes(wanted));

  return (
    <>
      <div className="toolbar">
        <h1>Users ({data.length})</h1>
        <input className="filter" type="search" aria-label="Filter users" placeholder="Filter by name or email" value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>
      <FormError>{failed}</FormError>
      <ul className="people">
        {shown.map((u) => (
          <li key={u.id}>
            <span className="avatar">{initial(u.username)}</span>
            <div className="grow">
              <strong>{u.username}</strong>
              <p className="meta">{u.email}</p>
            </div>
            {u.role === 'ADMIN' && <span className="badge">Admin</span>}
            {u.id !== user.id && (
              <button type="button" className="btn ghost danger-text" aria-label={`Delete ${u.username}`} onClick={() => remove(u)}>Delete</button>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}
