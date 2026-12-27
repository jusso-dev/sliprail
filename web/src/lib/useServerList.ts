import { useCallback, useEffect, useRef, useState } from 'react';
import { createLatestRequestTracker } from './asyncGuard';

const PAGE = 100;
/** The most that the server returns at once. */
const MOST = 1000;

interface ServerList<T> {
  /** Null until the first answer, so that a page does not claim that a list is empty while it loads. */
  rows: T[] | null;
  /** There are more, and they can be shown. */
  more: boolean;
  /** There are more, but only a narrower search can reach them. */
  tooMany: boolean;
  error: string;
  /** Nothing has been loaded, and the last try failed. The list may not be empty. */
  failed: boolean;
  showMore: () => void;
}

/**
 * A list that the server filters, so that a search also finds what is not on the screen. It asks again when the
 * filters or `refresh` change. The rows stay until the new ones are here, and keep their number on a refresh.
 */
export function useServerList<T>(load: (limit: number) => Promise<{ rows: T[]; more: boolean }>, filters: string, refresh: unknown): ServerList<T> {
  const [state, setState] = useState<{ rows: T[] | null; more: boolean; error: string; failed: boolean }>({ rows: null, more: false, error: '', failed: false });
  const [wanted, setWanted] = useState({ filters, limit: PAGE });
  const limit = wanted.filters === filters ? wanted.limit : PAGE;
  const latest = useRef(createLatestRequestTracker());
  const loadRef = useRef(load);
  loadRef.current = load;
  const asked = useRef<string | null>(null);

  useEffect(() => {
    const tracker = latest.current;
    return () => tracker.invalidate();
  }, []);

  useEffect(() => {
    const ask = async () => {
      const token = latest.current.next();
      asked.current = filters;
      try {
        const answer = await loadRef.current(limit);
        if (latest.current.isLatest(token)) setState({ ...answer, error: '', failed: false });
      } catch (err) {
        if (latest.current.isLatest(token)) setState((s) => ({ ...s, failed: true, error: err instanceof Error ? err.message : 'The list could not be loaded. Try again.' }));
      }
    };
    if (asked.current === null || asked.current === filters) {
      void ask();
      return;
    }
    const timer = window.setTimeout(() => void ask(), 250); // someone may still be typing
    return () => window.clearTimeout(timer);
  }, [filters, limit, refresh]);

  const showMore = useCallback(() => setWanted({ filters, limit: Math.min(MOST, limit + PAGE * (limit >= 300 ? 3 : 1)) }), [filters, limit]);
  return { rows: state.rows, more: state.more && limit < MOST, tooMany: state.more && limit >= MOST, error: state.error, failed: state.failed && state.rows === null, showMore };
}
