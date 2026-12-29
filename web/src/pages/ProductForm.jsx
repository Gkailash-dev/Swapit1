import { lazy, Suspense, useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import { request } from '../api';
import { useAuth } from '../auth';
import { CameraIcon, PinIcon } from '../components/Icons';
import { CardBody } from '../components/ProductCard';
import { ErrorState, FormError, Spinner } from '../components/States';
import { useFeedback } from '../feedback';
import { CATEGORIES } from '../options';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

// The map code is only downloaded when someone opens it
const LocationPicker = lazy(() => import('../components/LocationPicker'));

const MAX_PHOTO_BYTES = 10 * 1024 * 1024;

/** /sell adds a product; /products/:id/edit changes one. */
export default function ProductForm() {
  const { id } = useParams();
  return id ? <Edit id={id} /> : <Editor />;
}

function Edit({ id }) {
  const { data, error, load } = useLoad(`/products/${encodeURIComponent(id)}`);
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return <Spinner />;
  if (!data.mine) return <ErrorState message="You can only change your own products" />;
  return <Editor product={data} />;
}

function Editor({ product }) {
  const { user } = useAuth();
  const { toast } = useFeedback();
  const navigate = useNavigate();
  const [values, setValues] = useState(() => ({
    name: product?.name ?? '',
    description: product?.description ?? '',
    price: String(product?.price ?? ''),
    quantity: String(product?.quantity ?? '1'),
    location: product?.location ?? '',
    category: product?.category ?? '',
    email: product?.email ?? user.email ?? '',
    phoneNumber: String(product?.phoneNumber ?? ''),
  }));
  const [photo, setPhoto] = useState(null); // { file, url }
  const [dragging, setDragging] = useState(false);
  const [mapOpen, setMapOpen] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useTitle(product ? 'Edit listing' : 'Sell something');

  // Free the preview's memory when it is replaced or the page closes
  useEffect(() => () => {
    if (photo) URL.revokeObjectURL(photo.url);
  }, [photo]);

  function choose(file) {
    if (!file) return;
    if (!file.type.startsWith('image/')) return setError('That file is not an image');
    if (file.size > MAX_PHOTO_BYTES) return setError('The image must be smaller than 10 MB');
    setError('');
    setPhoto({ file, url: URL.createObjectURL(file) });
  }

  function drop(event) {
    event.preventDefault();
    setDragging(false);
    choose(event.dataTransfer.files[0]);
  }

  async function submit(event) {
    event.preventDefault();
    const clean = Object.fromEntries(Object.entries(values).map(([key, v]) => [key, v.trim()]));
    if (Object.values(clean).some((v) => !v)) return setError('Fill in every field');
    if (!product && !photo) return setError('Add a photo of your item');

    const form = new FormData();
    if (photo) form.append('file', photo.file);
    setBusy(true);
    setError('');
    try {
      let saved;
      if (product) {
        saved = await request(`/products/${product.id}`, {
          method: 'PUT',
          json: { ...clean, price: Number(clean.price), phoneNumber: Number(clean.phoneNumber) },
        });
        if (photo) await request(`/products/${product.id}/photo`, { method: 'POST', form });
      } else {
        Object.entries(clean).forEach(([key, v]) => form.append(key === 'phoneNumber' ? 'phone_number' : key, v));
        saved = await request('/products', { method: 'POST', form });
      }
      toast(product ? 'Changes saved' : 'Your item is on the stall');
      navigate(`/products/${saved.id}`);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const field = (name, label, props) => (
    <label className="field">
      <span>{label}</span>
      <input name={name} required value={values[name]} onChange={(e) => setValues({ ...values, [name]: e.target.value })} {...props} />
    </label>
  );

  return (
    <div className="sell">
      <form className="panel" onSubmit={submit}>
        <h1>{product ? 'Edit listing' : 'Put it on the stall'}</h1>

        <label
          className={dragging ? 'dropzone over' : 'dropzone'}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={drop}
        >
          <CameraIcon />
          <strong>{photo ? photo.file.name : product ? 'Change the photo' : 'Add a photo'}</strong>
          <span>Drop an image here or click to choose. Up to 10 MB.</span>
          <input className="visually-hidden" type="file" accept="image/*" aria-label="Photo" onChange={(e) => choose(e.target.files[0])} />
        </label>

        {field('name', 'What are you selling?', { maxLength: 100, placeholder: 'Wooden study table' })}
        <label className="field">
          <span>Describe it</span>
          <textarea
            name="description"
            rows="4"
            required
            maxLength={250}
            placeholder="Age, condition, anything a buyer should know"
            value={values.description}
            onChange={(e) => setValues({ ...values, description: e.target.value })}
          />
          <small>{values.description.length}/250</small>
        </label>
        <label className="field">
          <span>Category</span>
          <select name="category" required value={values.category} onChange={(e) => setValues({ ...values, category: e.target.value })}>
            <option value="">Choose one</option>
            {CATEGORIES.map((c) => <option key={c}>{c}</option>)}
          </select>
        </label>
        <div className="two">
          {field('price', 'Price (₹)', { type: 'number', min: 0, step: 'any', inputMode: 'decimal' })}
          {field('quantity', 'Quantity', { type: 'number', min: 1 })}
        </div>
        {field('location', 'Town or area', { maxLength: 100, autoComplete: 'address-level2' })}
        {!mapOpen && (
          <button type="button" className="btn ghost map-open" onClick={() => setMapOpen(true)}>
            <PinIcon />
            Choose on map
          </button>
        )}
        {mapOpen && (
          <Suspense fallback={<Spinner />}>
            <LocationPicker
              onPick={(location) => {
                setValues((current) => ({ ...current, location }));
                setMapOpen(false);
              }}
              onClose={() => setMapOpen(false)}
            />
          </Suspense>
        )}
        <div className="two">
          {field('email', 'Contact email', { type: 'email', autoComplete: 'email' })}
          {field('phoneNumber', 'Phone number', { type: 'tel', pattern: '[0-9]{10}', title: '10 digits', autoComplete: 'tel-national' })}
        </div>

        <FormError>{error}</FormError>
        <button className="btn wide" disabled={busy}>{busy ? 'Saving…' : product ? 'Save changes' : 'List it'}</button>
      </form>

      <aside className="preview" aria-label="Preview">
        <p>How buyers will see it</p>
        <div className="card">
          <CardBody
            product={{
              name: values.name,
              location: values.location,
              price: values.price === '' ? null : Number(values.price),
              image: photo?.url ?? product?.image,
            }}
          />
        </div>
      </aside>
    </div>
  );
}
