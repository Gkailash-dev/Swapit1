import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { SearchIcon } from '../components/Icons';
import { ProductGrid } from '../components/ProductCard';
import { Empty, ErrorState, GridSkeleton } from '../components/States';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

const SORTS = {
  new: { label: 'Newest first', by: (a, b) => b.id - a.id },
  low: { label: 'Price: low to high', by: (a, b) => (a.price ?? 0) - (b.price ?? 0) },
  high: { label: 'Price: high to low', by: (a, b) => (b.price ?? 0) - (a.price ?? 0) },
};

/** The most common towns in the list, used as one-tap searches. */
function popularPlaces(products) {
  const counts = new Map();
  products.forEach(({ location }) => {
    const place = location?.trim();
    if (place) counts.set(place, (counts.get(place) ?? 0) + 1);
  });
  return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([place]) => place);
}

export default function Home() {
  // The search is kept in the address, so it survives a refresh and can be shared
  const [params, setParams] = useSearchParams();
  const keyword = params.get('q') ?? '';
  const [sort, setSort] = useState('new');
  const { data, error, loading, load } = useLoad(`/products?keyword=${encodeURIComponent(keyword)}`);
  useTitle(keyword ? `Search: ${keyword}` : '');

  const products = data ? [...data].sort(SORTS[sort].by) : [];
  const places = keyword ? [] : popularPlaces(products);
  const searchFor = (q) => (q === keyword ? load() : setParams(q ? { q } : {}));

  function submit(event) {
    event.preventDefault();
    searchFor(new FormData(event.target).get('q').trim());
  }

  return (
    <>
      <section className="hero">
        <h1>Old things,<br /><em>new homes.</em></h1>
        <p>Find something good nearby, or pass on what you no longer use.</p>
        <form className="search" onSubmit={submit} role="search">
          <SearchIcon />
          <input key={keyword} name="q" type="search" defaultValue={keyword} aria-label="Search" placeholder="Cycle, study table, Chennai…" />
          <button className="btn">Search</button>
        </form>
        {places.length > 0 && (
          <div className="chips">
            {places.map((place) => (
              <button type="button" key={place} className="chip" onClick={() => searchFor(place)}>{place}</button>
            ))}
          </div>
        )}
      </section>

      <div className="toolbar">
        <h2>{keyword ? `Results for “${keyword}”` : 'Fresh on the stall'}</h2>
        <div className="row">
          {keyword && <button type="button" className="btn text" onClick={() => setParams({})}>Clear search</button>}
          <select aria-label="Sort by" value={sort} onChange={(e) => setSort(e.target.value)}>
            {Object.entries(SORTS).map(([value, { label }]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
      </div>

      {loading && <GridSkeleton />}
      {error && <ErrorState message={error} onRetry={load} />}
      {data && products.length > 0 && <ProductGrid products={products} />}
      {data && products.length === 0 && (
        <Empty title={keyword ? 'Nothing matches that' : 'The stall is empty'}>
          <p>{keyword ? 'Try a shorter word or another town.' : 'Be the first to list something.'}</p>
          <Link className="btn" to="/sell">Sell something</Link>
        </Empty>
      )}
    </>
  );
}
