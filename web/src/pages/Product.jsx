import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';

import { request } from '../api';
import { useAuth } from '../auth';
import { PinIcon } from '../components/Icons';
import Gallery from '../components/Gallery';
import PriceTag from '../components/PriceTag';
import ReportForm from '../components/ReportForm';
import SaveButton from '../components/SaveButton';
import { ErrorState, FormError, Spinner } from '../components/States';
import { useFeedback } from '../feedback';
import { ago, formatPrice, initial } from '../format';
import { useLoad } from '../useLoad';
import { useTitle } from '../useTitle';

export default function Product() {
  const { id } = useParams();
  const { user } = useAuth();
  const { toast, confirm } = useFeedback();
  const navigate = useNavigate();
  const { data: product, error, load } = useLoad(`/products/${encodeURIComponent(id)}`);
  const [failed, setFailed] = useState('');
  useTitle(product?.name);

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!product) return <Spinner />;

  async function remove() {
    const yes = await confirm({ title: 'Delete this listing?', body: `“${product.name}” will be removed for good.`, action: 'Delete' });
    if (!yes) return;
    try {
      await request(`/products/${product.id}`, { method: 'DELETE' });
      toast('Listing deleted');
      navigate(product.mine ? '/mine' : '/');
    } catch (e) {
      setFailed(e.message);
    }
  }

  async function setSold(sold) {
    if (sold) {
      const yes = await confirm({ title: 'Mark as sold?', body: `Buyers will no longer see “${product.name}”. You can undo this.`, action: 'Mark as sold' });
      if (!yes) return;
    }
    setFailed('');
    try {
      await request(`/products/${product.id}/sold`, { method: 'PUT', json: { sold } });
      toast(sold ? 'Marked as sold' : 'Back on sale');
      load();
    } catch (e) {
      setFailed(e.message);
    }
  }

  async function copyPhone() {
    try {
      await navigator.clipboard.writeText(String(product.phoneNumber));
      toast('Phone number copied');
    } catch {
      toast('Could not copy. Select the number instead.');
    }
  }

  const digits = String(product.phoneNumber ?? '');
  const whatsapp = `https://wa.me/${digits.length === 10 ? `91${digits}` : digits}?text=${encodeURIComponent(`Hi, is your “${product.name}” on SwapIt still available?`)}`;

  return (
    <>
      <Link className="back" to="/">← All listings</Link>
      <article className="detail">
        <Gallery product={product} />
        <div>
          <PriceTag big>{formatPrice(product.price)}</PriceTag>
          <h1>{product.name}</h1>
          {user && !product.mine && <SaveButton key={`save-${product.id}`} product={product} />}
          {product.sold && <p className="sold-note">Sold. Buyers can’t see this listing.</p>}
          <p className="meta"><PinIcon />{product.location} · {product.quantity} available{product.category && ` · ${product.category}`}</p>
          <p className="facts">
            {product.condition && <span className="badge">{product.condition}</span>}
            {product.createdAt && <span>Posted {ago(product.createdAt)}</span>}
          </p>
          <p className="description">{product.description}</p>

          <section className="seller" aria-label="Seller">
            <div className="row">
              <span className="avatar">{initial(product.email)}</span>
              <div>
                <h2>{product.mine ? 'Your contact details' : 'Talk to the seller'}</h2>
                <p>{product.email}</p>
                <p>{product.phoneNumber ?? 'Phone number hidden'}{product.mine && product.hidePhone && ' (hidden from buyers)'}</p>
              </div>
            </div>
            {!product.mine && (
              <div className="row">
                {product.chat && (user
                  ? <Link className="btn" to={`/chats/${product.id}/${user.id}`}>Chat with seller</Link>
                  : <Link className="btn" to="/login" state={{ from: `/products/${product.id}` }}>Log in to chat</Link>)}
                {product.phoneNumber && (
                  <>
                    <a className="btn whatsapp" href={whatsapp} target="_blank" rel="noreferrer">WhatsApp</a>
                    <a className="btn ghost" href={`tel:${product.phoneNumber}`}>Call</a>
                  </>
                )}
                <a className="btn ghost" href={`mailto:${product.email}?subject=${encodeURIComponent(product.name)}`}>Email</a>
                {product.phoneNumber && <button type="button" className="btn text" onClick={copyPhone}>Copy number</button>}
              </div>
            )}
          </section>

          <FormError>{failed}</FormError>
          <div className="row">
            {product.mine && (
              <button type="button" className="btn" onClick={() => setSold(!product.sold)}>
                {product.sold ? 'Mark as available' : 'Mark as sold'}
              </button>
            )}
            {product.mine && <Link className="btn ghost" to={`/products/${product.id}/edit`}>Edit listing</Link>}
            {(product.mine || user?.role === 'ADMIN') && (
              <button type="button" className="btn ghost danger-text" onClick={remove}>Delete</button>
            )}
          </div>
          {user && !product.mine && <ReportForm key={`report-${product.id}`} productId={product.id} />}
        </div>
      </article>
    </>
  );
}
