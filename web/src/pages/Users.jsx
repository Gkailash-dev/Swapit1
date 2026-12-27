import { useState } from 'react';

import { request } from '../api';
import { useAuth } from '../auth';
import { ErrorText, Loading } from '../components';
import { useLoad } from '../useLoad';

export default function Users() {
  const { user } = useAuth();
  const { data, error, loading, load } = useLoad('/admin/users');
  const [failed, setFailed] = useState('');

  async function remove(target) {
    if (!window.confirm(`Delete user "${target.username}"?`)) return;
    try {
      await request(`/admin/users/${target.id}`, { method: 'DELETE' });
      load();
    } catch (e) {
      setFailed(e.message);
    }
  }

  return (
    <>
      <h1>Users</h1>
      <ErrorText>{error || failed}</ErrorText>
      {loading && <Loading />}
      {data && (
        <div className="card scroll">
          <table>
            <thead>
              <tr><th>Username</th><th>Email</th><th>Role</th><th /></tr>
            </thead>
            <tbody>
              {data.map((u) => (
                <tr key={u.id}>
                  <td>{u.username}</td>
                  <td>{u.email}</td>
                  <td>{u.role}</td>
                  <td>{u.id !== user.id && <button className="button danger" onClick={() => remove(u)}>Delete</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
