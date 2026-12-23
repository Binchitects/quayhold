import { useState, type FormEvent } from 'react';
import { ChevronRight, Download, File as FileIcon, Folder, FolderClosed } from 'lucide-react';
import { api, ApiError, link } from '../api';
import type { PublicItem } from '../types';
import { Empty, Field, Loading, useLoad } from '../ui';
import { bytes, date } from '../format';

/** What someone holding a link sees. No account is involved. */
export function PublicLink({ token }: { token: string }) {
  const [path, setPath] = useState('');
  const [locked, setLocked] = useState(false);
  const [password, setPassword] = useState('');
  const [wrong, setWrong] = useState('');
  const { data, error, reload } = useLoad(() => api<PublicItem>('GET', `/public/${encodeURIComponent(token)}`, undefined, { path })
    .then(d => { setLocked(false); return d; }, e => { if (e instanceof ApiError && e.status === 401) setLocked(true); throw e; }), [token, path]);
  const unlock = (e: FormEvent) => {
    e.preventDefault();
    setWrong('');
    api('POST', `/public/${encodeURIComponent(token)}/unlock`, { password }).then(() => { setPassword(''); reload(); }, err => setWrong((err as Error).message));
  };
  const parts = path ? path.split('/') : [];
  const download = (p: string) => link(`/public/${encodeURIComponent(token)}/download`, { path: p });
  const child = (name: string) => (path ? `${path}/${name}` : name);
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
            <h1>{data.name}</h1>
            <p className="muted">Shared by {data.by}{data.expires ? ` · available until ${date(data.expires)}` : ''}</p>
          </header>
          {parts.length > 0 && <nav className="crumbs" aria-label="Breadcrumb">
            <a onClick={() => setPath('')}>Start</a>
            {parts.map((p, i) => <span key={i}><ChevronRight size={14} /><a onClick={() => setPath(parts.slice(0, i + 1).join('/'))}>{p}</a></span>)}
          </nav>}
          {!data.dir ? (
            <div className="card pad">
              <p><FileIcon size={18} /> {bytes(data.size)}</p>
              <a className="btn primary" href={download(path)}><Download size={16} />Download</a>
            </div>
          ) : (
            <div className="card">
              {data.entries.length === 0 ? <Empty icon={<Folder size={34} />} title="This folder is empty" /> : (
                <table><thead><tr><th>Name</th><th className="num">Size</th><th aria-label="Download" /></tr></thead>
                  <tbody>{data.entries.map(e => (
                    <tr key={e.name}>
                      <td className="name"><div>{e.dir ? <Folder className="ficon folder" /> : <FileIcon className="ficon" />}
                        {e.dir ? <a onClick={() => setPath(child(e.name))}>{e.name}</a> : <a href={download(child(e.name))}>{e.name}</a>}</div></td>
                      <td className="num muted">{e.dir ? '' : bytes(e.size)}</td>
                      <td className="act">{!e.dir && <a className="icon-btn" aria-label={`Download ${e.name}`} href={download(child(e.name))}><Download size={16} /></a>}</td>
                    </tr>
                  ))}</tbody>
                </table>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
