'use client';

import { useEffect, useState } from 'react';

/**
 * The visitor's chosen path ("What brings you here?"), kept in localStorage so
 * the home page and the nav can remember it. Every access is wrapped: in a
 * private window or with storage blocked the site works the same, it just
 * does not remember.
 */

export const PATH_IDS = ['agents', 'devices', 'security', 'curious'] as const;
export type PathId = (typeof PATH_IDS)[number];

const STORAGE_KEY = 'vouch-visitor-path';
const CHANGE_EVENT = 'vouch-visitor-path-change';

function isPathId(value: unknown): value is PathId {
  return typeof value === 'string' && (PATH_IDS as readonly string[]).includes(value);
}

export function readVisitorPath(): PathId | null {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return isPathId(value) ? value : null;
  } catch {
    return null;
  }
}

export function saveVisitorPath(id: PathId | null): void {
  try {
    if (id) window.localStorage.setItem(STORAGE_KEY, id);
    else window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage unavailable: nothing is remembered */
  }
  try {
    window.dispatchEvent(new Event(CHANGE_EVENT));
  } catch {
    /* no window */
  }
}

/** The saved path, kept in sync across components and tabs. Null on the server. */
export function useVisitorPath(): [PathId | null, (id: PathId | null) => void] {
  const [path, setPath] = useState<PathId | null>(null);

  useEffect(() => {
    const sync = () => setPath(readVisitorPath());
    sync();
    window.addEventListener(CHANGE_EVENT, sync);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener(CHANGE_EVENT, sync);
      window.removeEventListener('storage', sync);
    };
  }, []);

  return [path, saveVisitorPath];
}
