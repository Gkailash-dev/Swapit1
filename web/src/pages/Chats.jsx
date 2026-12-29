import { Link } from 'react-router-dom';

import { Empty, ErrorState, Spinner } from '../components/States';
import { ago, initial } from '../format';
import { useLoad } from '../useLoad';
import { usePoll } from '../usePoll';
import { useTitle } from '../useTitle';

export default function Chats() {
  const { data, error, load } = useLoad('/chats');
  usePoll(load, 10000);
  useTitle('Messages');

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return <Spinner />;

  return (
    <>
      <div className="toolbar"><h1>Messages</h1></div>
      {data.length === 0 && <Empty title="No messages yet"><p>Open a listing and tap “Chat with seller”.</p></Empty>}
      <ul className="people">
        {data.map((c) => (
          <li key={`${c.productId}:${c.buyerId}`}>
            <span className="avatar">{initial(c.otherName)}</span>
            <Link className="grow chat-link" to={`/chats/${c.productId}/${c.buyerId}`}>
              <strong>{c.otherName} · {c.productName}</strong>
              <span className="preview-text">{c.lastText}</span>
            </Link>
            <span className="meta">{ago(c.lastAt)}</span>
            {c.unread > 0 && <span className="badge">{c.unread} new</span>}
          </li>
        ))}
      </ul>
    </>
  );
}
