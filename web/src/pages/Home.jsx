import { useSearchParams } from 'react-router-dom';

import { ErrorText, Loading, ProductGrid } from '../components';
import { useLoad } from '../useLoad';

export default function Home() {
  // The search is kept in the address, so it survives a refresh and can be shared
  const [params, setParams] = useSearchParams();
  const keyword = params.get('q') ?? '';
  const { data, error, loading, load } = useLoad(`/products?keyword=${encodeURIComponent(keyword)}`);

  function search(event) {
    event.preventDefault();
    const q = new FormData(event.target).get('q').trim();
    if (q === keyword) load();
    else setParams(q ? { q } : {});
  }

  return (
    <>
      <section className="hero">
        <h1>Buy and sell near you</h1>
        <form className="search" onSubmit={search} role="search">
          <input key={keyword} name="q" defaultValue={keyword} aria-label="Search" placeholder="Search items or places" />
          <button className="button">Search</button>
        </form>
      </section>
      <ErrorText>{error}</ErrorText>
      {loading ? <Loading /> : data && (data.length ? <ProductGrid products={data} /> : <p className="muted">No products found.</p>)}
    </>
  );
}
