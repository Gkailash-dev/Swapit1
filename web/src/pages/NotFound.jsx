import { Link } from 'react-router-dom';

import { Empty } from '../components/States';
import { useTitle } from '../useTitle';

export default function NotFound() {
  useTitle('Page not found');
  return (
    <Empty title="This page has been sold">
      <p>Or it never existed.</p>
      <Link className="btn" to="/">Back to the stall</Link>
    </Empty>
  );
}
