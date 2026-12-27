import { useFocusEffect } from '@react-navigation/native';
import { useCallback, useRef, useState } from 'react';

import { request } from './api';

/** Loads `path`, and again whenever the screen is shown, so edits and deletes appear. */
export function useLoad(path) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const latest = useRef(0);

  const load = useCallback(async () => {
    const id = ++latest.current;
    setLoading(true);
    try {
      const result = await request(path);
      // A newer request (for example another search) may have started meanwhile
      if (id !== latest.current) return;
      setData(result);
      setError('');
    } catch (e) {
      if (id === latest.current) setError(e.message);
    } finally {
      if (id === latest.current) setLoading(false);
    }
  }, [path]);

  useFocusEffect(useCallback(() => { load(); }, [load]));

  return { data, error, setError, loading, load };
}
