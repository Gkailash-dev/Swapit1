import { useEffect } from 'react';

export function useTitle(title) {
  useEffect(() => {
    document.title = title ? `${title} · SwapIt` : 'SwapIt';
  }, [title]);
}
