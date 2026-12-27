import { Link } from 'react-router-dom';

import { PlusIcon } from '../components/Icons';
import { ProductGrid } from '../components/ProductCard';
import { Empty, ErrorState, GridSkeleton } from '../components/States';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

export default function MyProducts() {
  const { data, error, loading, load } = useLoad('/products/mine');
  useTitle('My stall');

  return (
    <>
      <div className="toolbar">
        <div>
          <h1>My stall</h1>
          {data && <p className="meta">{data.length} {data.length === 1 ? 'listing' : 'listings'}</p>}
        </div>
        <Link className="btn" to="/sell"><PlusIcon />New listing</Link>
      </div>
      {loading && <GridSkeleton />}
      {error && <ErrorState message={error} onRetry={load} />}
      {data?.length === 0 && (
        <Empty title="Nothing listed yet">
          <p>Got something gathering dust?</p>
          <Link className="btn" to="/sell">Sell something</Link>
        </Empty>
      )}
      {data?.length > 0 && <ProductGrid products={data} />}
    </>
  );
}
