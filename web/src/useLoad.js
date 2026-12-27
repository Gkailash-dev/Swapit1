import { useCallback, useEffect, useRef, useState } from 'react';

import { request } from './api';

export function useLoad(path) {
  const [result, setResult] = useState({ path: null, data: null, error: '' });
  const latest = useRef(0);

  const load = useCallback(async () => {
    const id = ++latest.current;
    let next;
    try {
      next = { path, data: await request(path), error: '' };
    } catch (e) {
      next = { path, data: null, error: e.message };
    }
    // Ignore answers to older requests, for example a previous search
    if (id === latest.current) setResult(next);
  }, [path]);

  useEffect(() => {
    load();
  }, [load]);

  const current = result.path === path;
  return { data: current ? result.data : null, error: current ? result.error : '', loading: !current, load };
}
