import { Link, NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom';

import { useAuth } from './auth';
import { Loading } from './components';
import AuthPage from './pages/AuthPage';
import Home from './pages/Home';
import MyProducts from './pages/MyProducts';
import Product from './pages/Product';
import ProductForm from './pages/ProductForm';
import Users from './pages/Users';

/** Sends visitors to the login page, then brings them back. */
function Private({ admin, children }) {
  const { user } = useAuth();
  const location = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  if (admin && user.role !== 'ADMIN') return <Navigate to="/" replace />;
  return children;
}

export default function App() {
  const { user, ready, logout } = useAuth();
  if (!ready) return <main><Loading /></main>;

  return (
    <>
      <header>
        <nav>
          <Link className="brand" to="/">SwapIt</Link>
          <span className="spacer" />
          {user ? (
            <>
              <NavLink to="/mine">My products</NavLink>
              {user.role === 'ADMIN' && <NavLink to="/users">Users</NavLink>}
              <span className="muted">{user.username}</span>
              <button className="link" onClick={logout}>Log out</button>
              <Link className="button" to="/sell">Sell something</Link>
            </>
          ) : (
            <>
              <NavLink to="/login">Log in</NavLink>
              <Link className="button" to="/register">Create account</Link>
            </>
          )}
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/products/:id" element={<Product />} />
          <Route path="/login" element={<AuthPage key="login" />} />
          <Route path="/register" element={<AuthPage key="register" register />} />
          <Route path="/sell" element={<Private><ProductForm key="new" /></Private>} />
          <Route path="/products/:id/edit" element={<Private><ProductForm key="edit" /></Private>} />
          <Route path="/mine" element={<Private><MyProducts /></Private>} />
          <Route path="/users" element={<Private admin><Users /></Private>} />
          <Route path="*" element={<p>Page not found. <Link to="/">Go to the home page</Link></p>} />
        </Routes>
      </main>
    </>
  );
}
