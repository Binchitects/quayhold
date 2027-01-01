import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import { Check, FolderClosed, Upload, X } from 'lucide-react';
import { api, ApiError, uploadTo, type Progress } from '../api';
import { percent, transferText } from '../transfer';
import type { RequestInfo } from '../types';
import { Field, Loading, useLoad } from '../ui';
import { bytes, date } from '../format';

type Sent = { name: string; at?: Progress; done?: boolean; error?: string };

/** What someone holding an upload request sees: they can add files and see nothing else. */
export function UploadRequest({ token }: { token: string }) {
  const base = `/public/${encodeURIComponent(token)}`;
  const [locked, setLocked] = useState(false);
  const [password, setPassword] = useState('');
  const [wrong, setWrong] = useState('');
  const [sent, setSent] = useState<Sent[]>([]);
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const { data, error, reload } = useLoad(() => api<RequestInfo>('GET', `${base}/request`)
    .then(d => { setLocked(false); return d; }, e => { if (e instanceof ApiError && e.status === 401) setLocked(true); throw e; }), [token]);
  const unlock = (e: FormEvent) => {
    e.preventDefault();
    setWrong('');
    api('POST', `${base}/unlock`, { password }).then(() => { setPassword(''); reload(); }, err => setWrong((err as Error).message));
  };

  async function send(files: File[]) {
    if (busy) return;
    setBusy(true);
    for (const file of files) {
      const put = (s: Partial<Sent>) => setSent(list => [...list.slice(0, -1), { ...list[list.length - 1], ...s }]);
      setSent(list => [...list, { name: file.name }]);
      if (data && file.size > data.maxFile) { put({ error: `Files can be at most ${bytes(data.maxFile)} each.` }); continue; }
      await uploadTo(`${base}/upload`, { name: file.name }, file, at => put({ at })).then(() => put({ done: true }), e => put({ error: (e as Error).message }));
    }
    setBusy(false);
    reload();
  }

  return (
    <div className="public">
      <div className="brand"><span><FolderClosed size={17} /></span>Quay<em>hold</em></div>
      {locked ? (
        <form className="card pad stack" onSubmit={unlock}>
          <h2>This link needs a password</h2>
          {wrong && <div className="alert" role="alert">{wrong}</div>}
          <Field label="Password"><input type="password" value={password} onChange={e => setPassword(e.target.value)} autoFocus required /></Field>
          <button className="btn primary">Open</button>
        </form>
      ) : !data ? <div className="card pad"><Loading error={error} /></div> : (
        <>
          <header>
            <h1>{data.title}</h1>
            <p className="muted">{data.by} is asking you for files{data.expires ? ` · until ${date(data.expires)}` : ''}</p>
          </header>
          <div className="card pad stack dropzone" onDragOver={(e: DragEvent) => e.preventDefault()}
            onDrop={e => { e.preventDefault(); send(Array.from(e.dataTransfer.files)); }}>
            <p className="muted">Up to {bytes(data.maxFile)} per file. {data.filesLeft} file{data.filesLeft === 1 ? '' : 's'} and {bytes(data.bytesLeft)} can still be sent. You cannot see what is already there.</p>
            <input ref={input} type="file" multiple hidden onChange={e => { if (e.target.files) send(Array.from(e.target.files)); e.target.value = ''; }} />
            <button className="btn primary" disabled={busy || !data.filesLeft} onClick={() => input.current?.click()}><Upload size={16} />Choose files</button>
          </div>
          {sent.length > 0 && <ul className="card members sent" aria-live="polite">{sent.map((s, i) => (
            <li key={i}>
              {s.error ? <X size={17} /> : s.done ? <Check size={17} /> : <Upload size={17} />}
              <span><strong>{s.name}</strong><small>{s.error ?? (s.done ? 'Sent' : s.at ? `${Math.floor(percent(s.at))}% · ${transferText(s.at)}` : 'Starting…')}</small></span>
            </li>
          ))}</ul>}
        </>
      )}
    </div>
  );
}
