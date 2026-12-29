import { useEffect } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';

import { useAuth } from '../auth';
import { displayName, initial } from '../format';
import { BoxIcon, HomeIcon, PlusIcon, UserIcon } from './Icons';

function Logo() {
  return (
    <Link to="/" className="logo">
      <img src="/favicon.svg" alt="" width="30" height="30" />
      SwapIt
    </Link>
  );
}

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const { pathname } = useLocation();

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  return (
    <>
      <a className="skip" href="#content">Skip to content</a>
      <header className="topbar">
        <div className="wrap bar">
          <Logo />
          <nav aria-label="Main" className="desktop-nav">
            <NavLink to="/" end>Browse</NavLink>
            {user && <NavLink to="/mine">My stall</NavLink>}
            {user?.role === 'ADMIN' && <NavLink to="/users">Users</NavLink>}
            {user?.role === 'ADMIN' && <NavLink to="/reports">Reports</NavLink>}
          </nav>
          <div className="row">
            {user ? (
              <>
                <Link className="avatar" to="/profile" aria-label="My profile" title={displayName(user)}>{initial(displayName(user))}</Link>
                {user.role === 'ADMIN' && <NavLink to="/users" className="mobile-only">Users</NavLink>}
                {user.role === 'ADMIN' && <NavLink to="/reports" className="mobile-only">Reports</NavLink>}
                <button type="button" className="btn text" onClick={logout}>Log out</button>
                <Link to="/sell" className="btn desktop-only"><PlusIcon />Sell</Link>
              </>
            ) : (
              <>
                <Link to="/login" className="btn text">Log in</Link>
                <Link to="/register" className="btn">Join</Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main id="content" className="wrap">{children}</main>

      <footer className="footer">
        <div className="wrap">
          <strong>SwapIt</strong>
          <span>Second-hand things, passed on to neighbours.</span>
        </div>
      </footer>

      <nav aria-label="Quick" className="tabbar">
        <NavLink to="/" end><HomeIcon />Browse</NavLink>
        <NavLink to="/sell"><PlusIcon />Sell</NavLink>
        <NavLink to="/mine"><BoxIcon />My stall</NavLink>
        {!user && <NavLink to="/login"><UserIcon />Account</NavLink>}
      </nav>
    </>
  );
}
