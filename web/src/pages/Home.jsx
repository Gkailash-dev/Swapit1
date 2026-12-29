import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { SearchIcon } from '../components/Icons';
import { ProductGrid } from '../components/ProductCard';
import { Empty, ErrorState, FormError, GridSkeleton } from '../components/States';
import { distanceKm } from '../geo';
import { CATEGORIES } from '../options';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

const SORTS = {
  new: { label: 'Newest first', by: (a, b) => b.id - a.id },
  low: { label: 'Price: low to high', by: (a, b) => (a.price ?? 0) - (b.price ?? 0) },
  high: { label: 'Price: high to low', by: (a, b) => (b.price ?? 0) - (a.price ?? 0) },
  near: { label: 'Nearest first', by: (a, b) => (a.distance ?? Infinity) - (b.distance ?? Infinity) },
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
  const [here, setHere] = useState(null);
  const [locationError, setLocationError] = useState('');
  const { data, error, loading, load } = useLoad(`/products?keyword=${encodeURIComponent(keyword)}`);
  useTitle(keyword ? `Search: ${keyword}` : '');

  // Category and price narrow down what the search returned
  const category = params.get('category') ?? '';
  const min = params.get('min') ?? '';
  const max = params.get('max') ?? '';
  const filtered = Boolean(category || min || max);
  function changeSort(value) {
    setSort(value);
    setLocationError('');
    if (value !== 'near' || here) return;
    const failed = () => {
      setSort('new');
      setLocationError('Allow location access to see what is nearest.');
    };
    if (!navigator.geolocation) failed();
    else navigator.geolocation.getCurrentPosition(({ coords }) => setHere(coords), failed, { timeout: 20000 });
  }

  const products = (data ?? [])
    .map((p) => (sort === 'near' && here && p.latitude != null ? { ...p, distance: distanceKm(here, p) } : p))
    .filter((p) => (!category || p.category === category) && (!min || p.price >= Number(min)) && (!max || p.price <= Number(max)))
    .sort(SORTS[sort].by);
  const places = keyword || !data ? [] : popularPlaces(data);
  const searchFor = (q) => (q === keyword ? load() : setParams(q ? { q } : {}));

  function narrow(name, value) {
    // The address bar is always current, even when two changes come in quick succession
    const next = new URLSearchParams(window.location.search);
    if (value) next.set(name, value);
    else next.delete(name);
    setParams(next, { replace: true });
  }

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

      <div className="filters">
        <div className="chips" role="group" aria-label="Category">
          {['', ...CATEGORIES].map((c) => (
            <button type="button" key={c} className={c === category ? 'chip on' : 'chip'} aria-pressed={c === category} onClick={() => narrow('category', c)}>
              {c || 'All'}
            </button>
          ))}
        </div>
        <div className="prices">
          <input type="number" min="0" inputMode="numeric" aria-label="Lowest price" placeholder="Min ₹" value={min} onChange={(e) => narrow('min', e.target.value)} />
          <span aria-hidden="true">to</span>
          <input type="number" min="0" inputMode="numeric" aria-label="Highest price" placeholder="Max ₹" value={max} onChange={(e) => narrow('max', e.target.value)} />
        </div>
      </div>

      <div className="toolbar">
        <h2>{keyword ? `Results for “${keyword}”` : 'Fresh on the stall'}</h2>
        <div className="row">
          {keyword && <button type="button" className="btn text" onClick={() => setParams({})}>Clear search</button>}
          <select aria-label="Sort by" value={sort} onChange={(e) => changeSort(e.target.value)}>
            {Object.entries(SORTS).map(([value, { label }]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
      </div>

      <FormError>{locationError}</FormError>
      {loading && <GridSkeleton />}
      {error && <ErrorState message={error} onRetry={load} />}
      {data && products.length > 0 && <ProductGrid products={products} />}
      {data && products.length === 0 && (
        <Empty title={keyword || filtered ? 'Nothing matches that' : 'The stall is empty'}>
          <p>{keyword || filtered ? 'Try another word, category or price.' : 'Be the first to list something.'}</p>
          <Link className="btn" to="/sell">Sell something</Link>
        </Empty>
      )}
    </>
  );
}
