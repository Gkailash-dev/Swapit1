import { Link } from 'react-router-dom';

import { ago, formatPrice } from '../format';
import { PinIcon } from './Icons';
import Photo from './Photo';
import PriceTag from './PriceTag';

export function CardBody({ product }) {
  return (
    <>
      <div className="card-media">
        <Photo src={product.image} alt={product.name || 'Your item'} />
        <PriceTag>{formatPrice(product.price)}</PriceTag>
        {product.sold && <span className="sold-badge">Sold</span>}
      </div>
      <div className="card-text">
        <h3>{product.name || 'Your item'}</h3>
        <p className="meta"><PinIcon />{product.location || 'Your town'}{product.createdAt && ` · ${ago(product.createdAt)}`}</p>
      </div>
    </>
  );
}

export function ProductGrid({ products }) {
  return (
    <ul className="grid">
      {products.map((product) => (
        <li key={product.id}>
          <Link className="card" to={`/products/${product.id}`}>
            <CardBody product={product} />
          </Link>
        </li>
      ))}
    </ul>
  );
}
