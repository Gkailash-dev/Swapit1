import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { FeedbackContext } from '../feedback';

export default function FeedbackProvider({ children }) {
  const [message, setMessage] = useState('');
  const [question, setQuestion] = useState(null);
  const dialog = useRef(null);

  useEffect(() => {
    if (!message) return undefined;
    const timer = setTimeout(() => setMessage(''), 3500);
    return () => clearTimeout(timer);
  }, [message]);

  useEffect(() => {
    if (question && !dialog.current.open) dialog.current.showModal();
  }, [question]);

  const confirm = useCallback((options) => new Promise((resolve) => setQuestion({ ...options, resolve })), []);
  const value = useMemo(() => ({ toast: setMessage, confirm }), [confirm]);

  function answer(yes) {
    question?.resolve(yes);
    dialog.current.close();
    setQuestion(null);
  }

  return (
    <FeedbackContext.Provider value={value}>
      {children}
      <div className="toast-area" role="status" aria-live="polite">
        {message && <p className="toast">{message}</p>}
      </div>
      {/* onCancel covers the Escape key */}
      <dialog ref={dialog} className="dialog" onCancel={(e) => { e.preventDefault(); answer(false); }}>
        <h2>{question?.title}</h2>
        <p>{question?.body}</p>
        <div className="row end">
          <button type="button" className="btn ghost" onClick={() => answer(false)}>Keep it</button>
          <button type="button" className="btn danger" onClick={() => answer(true)}>{question?.action}</button>
        </div>
      </dialog>
    </FeedbackContext.Provider>
  );
}
