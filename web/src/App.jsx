import { Navigate, Route, Routes, useLocation } from 'react-router-dom';

import { useAuth } from './auth';
import Layout from './components/Layout';
import { Spinner } from './components/States';
import AuthPage from './pages/AuthPage';
import GoogleCallback from './pages/GoogleCallback';
import Home from './pages/Home';
import MyProducts from './pages/MyProducts';
import NotFound from './pages/NotFound';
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
  const { ready } = useAuth();
  if (!ready) return <Spinner />;

  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/products/:id" element={<Product />} />
        <Route path="/login" element={<AuthPage key="login" />} />
        <Route path="/register" element={<AuthPage key="register" register />} />
        <Route path="/auth/google" element={<GoogleCallback />} />
        <Route path="/sell" element={<Private><ProductForm key="new" /></Private>} />
        <Route path="/products/:id/edit" element={<Private><ProductForm key="edit" /></Private>} />
        <Route path="/mine" element={<Private><MyProducts /></Private>} />
        <Route path="/users" element={<Private admin><Users /></Private>} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Layout>
  );
}
