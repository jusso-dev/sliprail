import { useCallback, useState } from 'react';

/** Reads one value of the address. Anything that is not allowed counts as the fallback. */
export function readParam<T extends string>(search: string, name: string, fallback: T, allowed?: readonly T[]): T {
  const raw = new URLSearchParams(search).get(name);
  if (raw === null || (allowed && !allowed.includes(raw as T))) return fallback;
  return raw as T;
}

/** The address with one value changed. The fallback is left out, to keep the address short. */
export function withParam(search: string, name: string, value: string, fallback: string): string {
  const params = new URLSearchParams(search);
  if (value === fallback) params.delete(name);
  else params.set(name, value);
  const text = params.toString();
  return text ? `?${text}` : '';
}

/** A tab or a filter that lives in the address, so that a reload or a shared link keeps it. */
export function useUrlState<T extends string = string>(name: string, fallback: T, allowed?: readonly T[]): [T, (next: T) => void] {
  const [value, setValue] = useState<T>(() => readParam(window.location.search, name, fallback, allowed));
  const set = useCallback(
    (next: T) => {
      setValue(next);
      window.history.replaceState(null, '', window.location.pathname + withParam(window.location.search, name, next, fallback));
    },
    [name, fallback],
  );
  return [value, set];
}
