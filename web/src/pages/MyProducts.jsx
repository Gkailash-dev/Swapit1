import { Link } from 'react-router-dom';

import { ErrorText, Loading, ProductGrid } from '../components';
import { useLoad } from '../useLoad';

export default function MyProducts() {
  const { data, error, loading } = useLoad('/products/mine');
  return (
    <>
      <h1>My products</h1>
      <ErrorText>{error}</ErrorText>
      {loading && <Loading />}
      {data?.length === 0 && <p>You have not listed anything yet. <Link to="/sell">Sell something</Link></p>}
      {data?.length > 0 && <ProductGrid products={data} />}
    </>
  );
}
