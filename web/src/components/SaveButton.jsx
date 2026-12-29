import { useState } from 'react';

import { request } from '../api';
import { useFeedback } from '../feedback';
import { HeartIcon } from './Icons';

export default function SaveButton({ product, onChange, className = '' }) {
  const { toast } = useFeedback();
  const [saved, setSaved] = useState(product.saved);

  async function toggle() {
    const next = !saved;
    setSaved(next);
    try {
      await request(`/products/${product.id}/saved`, { method: 'PUT', json: { saved: next } });
      onChange?.();
    } catch (e) {
      setSaved(!next);
      toast(e.message);
    }
  }

  return (
    <button type="button" className={`heart ${className}`} aria-pressed={saved} aria-label={`Save ${product.name}`} onClick={toggle}>
      <HeartIcon />
    </button>
  );
}
