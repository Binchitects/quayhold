import { useSyncExternalStore } from 'react';

const listeners = new Set<() => void>();
const notify = () => listeners.forEach(f => f());
window.addEventListener('popstate', notify);

export function navigate(to: string, replace = false) {
  history[replace ? 'replaceState' : 'pushState'](null, '', to);
  notify();
}

export function usePath() {
  return useSyncExternalStore(
    f => { listeners.add(f); return () => { listeners.delete(f); }; },
    () => location.pathname,
  );
}
