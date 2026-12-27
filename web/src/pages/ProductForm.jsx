import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import { request } from '../api';
import { useAuth } from '../auth';
import { ErrorText, Loading } from '../components';
import { useLoad } from '../useLoad';

/** /sell adds a product; /products/:id/edit changes one. */
export default function ProductForm() {
  const { id } = useParams();
  return id ? <Edit id={id} /> : <Fields />;
}

function Edit({ id }) {
  const { data, error } = useLoad(`/products/${encodeURIComponent(id)}`);
  if (!data) return error ? <ErrorText>{error}</ErrorText> : <Loading />;
  if (!data.mine) return <ErrorText>You can only change your own products</ErrorText>;
  return <Fields product={data} />;
}

function Fields({ product }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [preview, setPreview] = useState(product?.image);
  const [file, setFile] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!file) return;
    const url = URL.createObjectURL(file);
    setPreview(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  async function submit(event) {
    event.preventDefault();
    const values = Object.fromEntries(
      [...new FormData(event.target)].filter(([key]) => key !== 'file').map(([key, v]) => [key, v.trim()]),
    );
    if (Object.values(values).some((v) => !v)) return setError('Fill in every field');

    const photo = new FormData();
    if (file) photo.append('file', file);
    setBusy(true);
    setError('');
    try {
      let saved;
      if (product) {
        saved = await request(`/products/${product.id}`, {
          method: 'PUT',
          json: { ...values, price: Number(values.price), phoneNumber: Number(values.phoneNumber) },
        });
        if (file) await request(`/products/${product.id}/photo`, { method: 'POST', form: photo });
      } else {
        Object.entries(values).forEach(([key, v]) => photo.append(key === 'phoneNumber' ? 'phone_number' : key, v));
        saved = await request('/products', { method: 'POST', form: photo });
      }
      navigate(`/products/${saved.id}`);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const input = (name, label, props) => (
    <label>
      {label}
      <input name={name} required defaultValue={product?.[name] ?? (name === 'email' ? user.email : '')} {...props} />
    </label>
  );

  return (
    <form className="panel" onSubmit={submit}>
      <h1>{product ? 'Edit product' : 'Sell something'}</h1>
      {preview && <img className="photo" src={preview} alt="Preview" />}
      <label>
        Photo
        <input name="file" type="file" accept="image/*" required={!product} onChange={(e) => setFile(e.target.files[0] ?? null)} />
      </label>
      {input('name', 'Product name')}
      <label>
        Description
        <textarea name="description" rows="3" required defaultValue={product?.description} />
      </label>
      <div className="two">
        {input('price', 'Price (₹)', { type: 'number', min: 0, step: 'any' })}
        {input('quantity', 'Quantity', { type: 'number', min: 1 })}
      </div>
      {input('location', 'Location')}
      <div className="two">
        {input('email', 'Contact email', { type: 'email' })}
        {input('phoneNumber', 'Phone number (10 digits)', { type: 'tel', pattern: '[0-9]{10}' })}
      </div>
      <ErrorText>{error}</ErrorText>
      <button className="button" disabled={busy}>{busy ? 'Saving…' : product ? 'Save changes' : 'List product'}</button>
    </form>
  );
}
