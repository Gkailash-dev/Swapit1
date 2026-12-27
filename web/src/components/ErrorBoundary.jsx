import { Component } from 'react';

/** Shows a friendly page instead of a blank screen if something crashes while drawing. */
export default class ErrorBoundary extends Component {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <main className="state">
        <h1>Something broke</h1>
        <p>Reload the page to try again.</p>
        <button type="button" className="btn" onClick={() => window.location.assign('/')}>Reload</button>
      </main>
    );
  }
}
