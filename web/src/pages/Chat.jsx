import { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { request } from '../api';
import { ErrorState, FormError, Spinner } from '../components/States';
import { useLoad } from '../useLoad';
import { usePoll } from '../usePoll';
import { useTitle } from '../useTitle';

export default function Chat() {
  const { productId, buyerId } = useParams();
  const path = `/chats/${encodeURIComponent(productId)}/${encodeURIComponent(buyerId)}`;
  const { data, error, load } = useLoad(path);
  const [text, setText] = useState('');
  const [failed, setFailed] = useState('');
  const [busy, setBusy] = useState(false);
  const end = useRef(null);
  const count = data?.messages.length ?? 0;
  usePoll(load, 4000);
  useTitle(data ? `Chat with ${data.otherName}` : 'Chat');

  useEffect(() => {
    if (count) end.current?.scrollIntoView({ block: 'nearest' });
  }, [count]);

  async function send(event) {
    event.preventDefault();
    if (!text.trim() || busy) return;
    setBusy(true);
    setFailed('');
    try {
      await request(path, { method: 'POST', json: { text } });
      setText('');
      await load();
    } catch (e) {
      setFailed(e.message);
    }
    setBusy(false);
  }

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return <Spinner />;

  return (
    <div className="chat">
      <Link className="back" to="/chats">← All messages</Link>
      <h1>{data.otherName}</h1>
      <p className="meta">About <Link to={`/products/${data.productId}`}>{data.productName}</Link></p>
      <ul className="bubbles" aria-live="polite">
        {count === 0 && <li className="meta">Say hello and ask your question.</li>}
        {data.messages.map((m) => (
          <li key={m.id} className={m.mine ? 'bubble mine' : 'bubble'}>
            {m.text}
            <time dateTime={m.createdAt}>{new Date(m.createdAt).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}</time>
          </li>
        ))}
        <li ref={end} />
      </ul>
      <FormError>{failed}</FormError>
      <form className="composer" onSubmit={send}>
        <input aria-label="Message" placeholder="Write a message" maxLength={500} value={text} onChange={(e) => setText(e.target.value)} />
        <button className="btn" disabled={busy || !text.trim()}>Send</button>
      </form>
    </div>
  );
}
