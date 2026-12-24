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

/** Uploads one file with progress; fetch cannot report upload progress. */
export const upload = (dir: string, file: File, onProgress: (fraction: number) => void) => uploadTo('/fs/upload', { path: dir, name: file.name }, file, onProgress);

export function uploadTo(path: string, query: Query, file: File, onProgress: (fraction: number) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url(path, query));
    xhr.setRequestHeader('x-csrf', csrf);
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    xhr.upload.onprogress = e => e.lengthComputable && onProgress(e.loaded / e.total);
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
