import { useState } from 'react';

import { request } from '../api';
import { useFeedback } from '../feedback';
import { REPORT_REASONS } from '../options';
import { FormError } from './States';

export default function ReportForm({ productId }) {
  const { toast } = useFeedback();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState(REPORT_REASONS[0]);
  const [error, setError] = useState('');

  async function send(event) {
    event.preventDefault();
    setError('');
    try {
      await request(`/products/${productId}/report`, { method: 'POST', json: { reason } });
      toast('Thank you. An admin will check it.');
      setOpen(false);
    } catch (e) {
      setError(e.message);
    }
  }

  if (!open) return <button type="button" className="btn text report-open" onClick={() => setOpen(true)}>Report this listing</button>;
  return (
    <form className="report" onSubmit={send}>
      <label className="field">
        <span>What is wrong?</span>
        <select value={reason} onChange={(e) => setReason(e.target.value)}>
          {REPORT_REASONS.map((r) => <option key={r}>{r}</option>)}
        </select>
      </label>
      <FormError>{error}</FormError>
      <div className="row">
        <button className="btn">Send report</button>
        <button type="button" className="btn text" onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </form>
  );
}
