import { useState, type FormEvent } from 'react';
import { Download, FileText, Folder, Search as SearchIcon } from 'lucide-react';
import { api, link } from '../api';
import { navigate } from '../router';
import type { SearchResults } from '../types';
import { Empty, Loading, useLoad } from '../ui';
import { bytes, date } from '../format';

const folderUrl = (path: string) => `/files/${path.split('/').map(encodeURIComponent).join('/')}`;

export function Search() {
  const initial = new URLSearchParams(location.search);
  const [text, setText] = useState(initial.get('q') ?? '');
  const [asked, setAsked] = useState(text.trim());
  const [folder, setFolder] = useState(initial.get('in') ?? '');
  const { data, error, reload } = useLoad(
    () => asked.length < 2 ? Promise.resolve(null) : api<SearchResults>('POST', '/search', { q: asked, in: folder }),
    [asked, folder],
  );
  const submit = (e: FormEvent) => { e.preventDefault(); setAsked(text.trim()); reload(); };
  const go = (to: string) => (e: React.MouseEvent) => { if (e.metaKey || e.ctrlKey) return; e.preventDefault(); navigate(to); };
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Files</span></div><h1>Search</h1></div></header>
      <form className="toolbar" onSubmit={submit} role="search">
        <div className="search grow"><SearchIcon size={16} /><input autoFocus aria-label="Search names and contents" placeholder="Words in a file name or inside a file" value={text} onChange={e => setText(e.target.value)} /></div>
        <button className="btn primary" disabled={text.trim().length < 2}>Search</button>
      </form>
      {folder && <p className="muted">Only in {folder}. <button className="link" onClick={() => setFolder('')}>Search everywhere</button></p>}
      {asked.length < 2
        ? <Empty icon={<SearchIcon size={28} />} title="Find a file">Names, and the text of plain text, PDF, Word, Excel, PowerPoint and OpenDocument files you may open.</Empty>
        : !data ? <Loading error={error} />
        : data.results.length === 0
          ? <Empty icon={<SearchIcon size={28} />} title="Nothing found">{data.indexing ? 'The server is still reading the files. Try again shortly.' : 'No file you may open matches.'}</Empty>
          : <>
            {(data.more || data.indexing) && <p className="muted">{data.more ? 'Showing the first 100. Add words to narrow the search.' : 'Still reading the files; there may be more.'}</p>}
            <div className="card hits">
              {data.results.map(r => {
                const parent = r.path.slice(0, r.path.lastIndexOf('/'));
                const to = folderUrl(r.dir ? r.path : parent);
                return (
                  <div key={r.path} className="hit">
                    {r.dir ? <Folder size={18} /> : <FileText size={18} />}
                    <div>
                      <a href={to} onClick={go(to)}>{r.name}</a>
                      <small>{parent}{!r.dir && ` · ${bytes(r.size)}`} · {date(r.modified)}</small>
                      {r.snippet.length > 0 && <p>…{r.snippet.map((s, i) => s.hit ? <mark key={i}>{s.text}</mark> : <span key={i}>{s.text}</span>)}…</p>}
                    </div>
                    {!r.dir && <a className="icon-btn" href={link('/fs/download', { path: r.path })} title="Download" aria-label={`Download ${r.name}`}><Download size={16} /></a>}
                  </div>
                );
              })}
            </div>
          </>}
    </div>
  );
}
