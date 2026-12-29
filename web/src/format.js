export const formatPrice = (value) => (value == null ? 'Ask' : `₹${Number(value).toLocaleString('en-IN')}`);

export const initial = (name) => (name?.trim()?.[0] ?? '?').toUpperCase();

export const displayName = (user) => user.displayName || user.username;

/** "today", "3 days ago"... Listings made before dates were saved show nothing. */
export function ago(iso) {
  if (!iso) return '';
  const days = Math.floor((Date.now() - new Date(iso).getTime()) / 86400000);
  if (days < 1) return 'today';
  if (days === 1) return 'yesterday';
  if (days < 30) return `${days} days ago`;
  const months = Math.floor(days / 30);
  return months === 1 ? 'a month ago' : `${months} months ago`;
}
