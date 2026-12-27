export function Empty({ title, children }) {
  return (
    <div className="state">
      <svg viewBox="0 0 120 90" width="120" height="90" aria-hidden="true">
        <path d="M14 34h92l-10 48H24z" fill="#f3b73e" stroke="#1d1b16" strokeWidth="3" strokeLinejoin="round" />
        <path d="M36 34c0-34 48-34 48 0" fill="none" stroke="#1d1b16" strokeWidth="3" />
        <path d="M45 56h.1M75 56h.1M48 70q12-9 24 0" stroke="#1d1b16" strokeWidth="4" strokeLinecap="round" fill="none" />
      </svg>
      <h2>{title}</h2>
      {children}
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <div className="state" role="alert">
      <h2>That did not load</h2>
      <p>{message}</p>
      {onRetry && <button type="button" className="btn" onClick={onRetry}>Try again</button>}
    </div>
  );
}

export function GridSkeleton() {
  return (
    <ul className="grid" aria-label="Loading">
      {[1, 2, 3, 4].map((n) => (
        <li key={n} className="card skeleton">
          <div className="card-media" />
          <div className="card-text"><i /><i /></div>
        </li>
      ))}
    </ul>
  );
}

export const Spinner = () => <div className="spinner" role="status" aria-label="Loading" />;

export const FormError = ({ children }) => (children ? <p className="form-error" role="alert">{children}</p> : null);
