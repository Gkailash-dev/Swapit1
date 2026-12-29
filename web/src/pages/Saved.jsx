import { Link } from 'react-router-dom';

import { ProductGrid } from '../components/ProductCard';
import { Empty, ErrorState, GridSkeleton } from '../components/States';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

export default function Saved() {
  const { data, error, loading, load } = useLoad('/products/saved');
  useTitle('Saved');

  return (
    <>
      <div className="toolbar"><h1>Saved</h1></div>
      {loading && <GridSkeleton />}
      {error && <ErrorState message={error} onRetry={load} />}
      {data?.length === 0 && (
        <Empty title="Nothing saved yet">
          <p>Tap the heart on anything you want to come back to.</p>
          <Link className="btn" to="/">Browse</Link>
        </Empty>
      )}
      {data?.length > 0 && <ProductGrid products={data} onSaveChange={load} />}
    </>
  );
}
