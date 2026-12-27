import { Link } from 'react-router-dom';

export const price = (value) => (value == null ? 'Price on request' : `₹${Number(value).toLocaleString('en-IN')}`);

export function Photo({ product }) {
  return product.image ? (
    <img className="photo" src={product.image} alt={product.name} />
  ) : (
    <div className="photo empty">No photo</div>
  );
}

export function ProductGrid({ products }) {
  return (
    <ul className="grid">
      {products.map((p) => (
        <li key={p.id}>
          <Link className="tile" to={`/products/${p.id}`}>
            <Photo product={p} />
            <div className="tile-text">
              <strong className="price">{price(p.price)}</strong>
              <span>{p.name}</span>
              <span className="muted">{p.location}</span>
            </div>
          </Link>
        </li>
      ))}
    </ul>
  );
}

export const ErrorText = ({ children }) => (children ? <p className="error" role="alert">{children}</p> : null);

export const Loading = () => <p className="muted">Loading…</p>;
