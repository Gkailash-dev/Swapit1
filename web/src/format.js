export const formatPrice = (value) => (value == null ? 'Ask' : `₹${Number(value).toLocaleString('en-IN')}`);

export const initial = (name) => (name?.trim()?.[0] ?? '?').toUpperCase();
