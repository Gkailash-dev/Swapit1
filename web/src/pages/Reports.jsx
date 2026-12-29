import { useState } from 'react';
import { Link } from 'react-router-dom';

import { request } from '../api';
import { Empty, ErrorState, FormError, Spinner } from '../components/States';
import { useFeedback } from '../feedback';
import { ago } from '../format';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

export default function Reports() {
  const { toast, confirm } = useFeedback();
  const { data, error, load } = useLoad('/admin/reports');
  const [failed, setFailed] = useState('');
  useTitle('Reports');

  async function act(path, message) {
    try {
      await request(path, { method: 'DELETE' });
      toast(message);
      load();
    } catch (e) {
      setFailed(e.message);
    }
  }

  async function removeListing(report) {
    const yes = await confirm({ title: 'Delete this listing?', body: `“${report.productName}” will be removed for good.`, action: 'Delete' });
    if (yes) act(`/products/${report.productId}`, 'Listing deleted');
  }

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return <Spinner />;

  return (
    <>
      <div className="toolbar"><h1>Reports ({data.length})</h1></div>
      <FormError>{failed}</FormError>
      {data.length === 0 && <Empty title="No reports"><p>Nothing to check right now.</p></Empty>}
      <ul className="people">
        {data.map((r) => (
          <li key={r.id}>
            <div className="grow">
              <Link to={`/products/${r.productId}`}><strong>{r.productName}</strong></Link>
              <p className="meta">{r.reason} · reported by {r.reporter} {ago(r.createdAt)}</p>
            </div>
            <button type="button" className="btn ghost" onClick={() => act(`/admin/reports/${r.id}`, 'Report dismissed')}>Dismiss</button>
            <button type="button" className="btn ghost danger-text" onClick={() => removeListing(r)}>Delete listing</button>
          </li>
        ))}
      </ul>
    </>
  );
}
