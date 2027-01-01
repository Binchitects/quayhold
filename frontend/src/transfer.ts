import type { Progress } from './api';
import { bytes, duration } from './format';

export const percent = (p: Progress) => (p.total ? (p.sent / p.total) * 100 : 100);

/** "12 MB of 80 MB · 4.0 MB/s · 17 s left" */
export function transferText(p: Progress) {
  if (p.sent >= p.total) return 'Finishing…';
  const parts = [`${bytes(p.sent)} of ${bytes(p.total)}`];
  if (p.rate !== null) parts.push(`${bytes(Math.round(p.rate))}/s`, p.left === null ? 'waiting' : `${duration(p.left)} left`);
  return parts.join(' · ');
}
