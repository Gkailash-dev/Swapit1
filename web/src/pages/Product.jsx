import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';

import { request } from '../api';
import { useAuth } from '../auth';
import { ErrorText, Loading, Photo, price } from '../components';
import { useLoad } from '../useLoad';

export default function Product() {
  const { id } = useParams();
  const { user } = useAuth();
  const navigate = useNavigate();
  const { data: product, error } = useLoad(`/products/${encodeURIComponent(id)}`);
  const [failed, setFailed] = useState('');

  if (!product) return error ? <ErrorText>{error}</ErrorText> : <Loading />;

  async function remove() {
    if (!window.confirm(`Delete "${product.name}"?`)) return;
    try {
      await request(`/products/${product.id}`, { method: 'DELETE' });
      navigate(product.mine ? '/mine' : '/');
    } catch (e) {
      setFailed(e.message);
    }
  }

  return (
    <article className="detail">
      <Photo product={product} />
      <div>
        <p className="price big">{price(product.price)}</p>
        <h1>{product.name}</h1>
        <p className="muted">{product.location} · {product.quantity} available</p>
        <p className="description">{product.description}</p>

        <section className="card">
          <h2>Seller</h2>
          <p><a href={`mailto:${product.email}?subject=${encodeURIComponent(product.name)}`}>{product.email}</a></p>
          <p><a href={`tel:${product.phoneNumber}`}>{product.phoneNumber}</a></p>
        </section>

        <ErrorText>{failed}</ErrorText>
        <div className="actions">
          {product.mine && <Link className="button" to={`/products/${product.id}/edit`}>Edit</Link>}
          {(product.mine || user?.role === 'ADMIN') && <button className="button danger" onClick={remove}>Delete</button>}
        </div>
      </div>
    </article>
  );
}
