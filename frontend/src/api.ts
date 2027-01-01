let csrf = '';
export const setCsrf = (v: string) => { csrf = v; };
let onSignedOut: () => void = () => {};
export const whenSignedOut = (f: () => void) => { onSignedOut = f; };

export class ApiError extends Error {
  constructor(message: string, public status: number, public needCode = false) { super(message); }
}

type Query = Record<string, string | number | undefined>;
const url = (path: string, query?: Query) => {
  const q = new URLSearchParams();
  Object.entries(query ?? {}).forEach(([k, v]) => v !== undefined && v !== '' && q.set(k, String(v)));
  const s = q.toString();
  return `/api${path}${s ? `?${s}` : ''}`;
};
export const link = url;

export async function api<T = void>(method: string, path: string, body?: unknown, query?: Query): Promise<T> {
  if (import.meta.env.MODE === 'mock') {
    const { mock } = await import('./mock/mock');
    return mock(method, path, body, query) as T;
  }
  const res = await fetch(url(path, query), {
    method,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(method !== 'GET' ? { 'x-csrf': csrf } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && path !== '/login') onSignedOut();
  const text = await res.text();
  let data: any;
  try { data = text ? JSON.parse(text) : undefined; } catch { /* a proxy or parser error page */ }
  if (!res.ok) throw new ApiError(data?.error ?? (res.status >= 500 ? 'The server is not responding.' : 'The request failed.'), res.status, !!data?.needCode);
  return data as T;
}

/** Bytes handed to the network, the current speed, and the seconds still needed once it is known. */
export type Progress = { sent: number; total: number; rate: number | null; left: number | null };

/** Speed over the last few seconds, so that the estimate follows the connection without jumping. */
function meter(total: number) {
  const samples = [{ at: performance.now(), sent: 0 }];
  return (sent: number): Progress => {
    const at = performance.now();
    samples.push({ at, sent });
    while (samples.length > 2 && at - samples[1].at > 5000) samples.shift();
    const seconds = (at - samples[0].at) / 1000;
    const rate = seconds >= 1 ? (sent - samples[0].sent) / seconds : null;
    return { sent, total, rate, left: rate ? (total - sent) / rate : null };
  };
}

/** Uploads one file with progress; fetch cannot report upload progress. */
export const upload = (dir: string, file: File, onProgress: (p: Progress) => void) => uploadTo('/fs/upload', { path: dir, name: file.name }, file, onProgress);

export function uploadTo(path: string, query: Query, file: File, onProgress: (p: Progress) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url(path, query));
    xhr.setRequestHeader('x-csrf', csrf);
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    const measure = meter(file.size);
    let sent = 0;
    // A stalled connection sends no events, so the speed is measured again every second.
    const tick = window.setInterval(() => onProgress(measure(sent)), 1000);
    xhr.upload.onprogress = e => { sent = Math.min(e.loaded, file.size); onProgress(measure(sent)); };
    xhr.onloadend = () => window.clearInterval(tick);
    // Everything is on its way; the server may still be storing or scanning it.
    xhr.upload.onload = () => { window.clearInterval(tick); sent = file.size; onProgress({ sent, total: file.size, rate: null, left: 0 }); };
    xhr.onload = () => {
      if (xhr.status < 300) return resolve();
      let message = 'The upload failed.';
      try { message = JSON.parse(xhr.responseText).error; } catch { /* not JSON */ }
      reject(new ApiError(message, xhr.status));
    };
    xhr.onerror = () => reject(new ApiError('The upload was interrupted.', 0));
    xhr.send(file);
  });
}
