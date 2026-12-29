import { useEffect } from 'react';

/** Runs the task again every few seconds, but not while the tab is in the background. */
export function usePoll(task, milliseconds) {
  useEffect(() => {
    const timer = setInterval(() => {
      if (!document.hidden) task();
    }, milliseconds);
    return () => clearInterval(timer);
  }, [task, milliseconds]);
}
