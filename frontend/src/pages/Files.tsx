import { useEffect, useMemo, useRef, useState, type DragEvent, type MouseEvent } from 'react';
import {
  ArchiveRestore, ChevronRight, Copy, Download, Eye, EyeOff, File as FileIcon, FileImage, FileSpreadsheet, FileText, Folder, FolderOpen, FolderPlus,
  HardDrive, History, Link2, Info, MoreHorizontal, Pencil, Search, Share2, Trash2, Upload, UsersRound,
} from 'lucide-react';
import { ShareDialog } from './Share';
import { DeletedDialog, VersionsTab } from './History';
import { api, link, upload, type Progress } from '../api';
import { percent, transferText } from '../transfer';
import { navigate } from '../router';
import { useMe } from '../app';
import type { Entry, Listing, Notices } from '../types';
import { Confirm, ContextMenu, Dialog, Empty, Field, Loading, Tabs, useAction, useLoad, useToast, type MenuItem, type MenuState } from '../ui';
import { bytes, dateTime } from '../format';
import { SecurityTab } from './Security';

const filesUrl = (path: string) => `/files${path ? `/${path.split('/').map(encodeURIComponent).join('/')}` : ''}`;
const AREA: Record<string, string> = { homes: 'Personal folders', groups: 'Group folders', shares: 'Server shares' };

function icon(e: Entry) {
  if (e.dir) return <Folder className="ficon folder" />;
  const ext = e.name.split('.').pop()!.toLowerCase();
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'heic'].includes(ext)) return <FileImage className="ficon image" />;
  if (['xls', 'xlsx', 'csv', 'ods'].includes(ext)) return <FileSpreadsheet className="ficon sheet" />;
  if (['pdf', 'doc', 'docx', 'txt', 'md', 'odt'].includes(ext)) return <FileText className="ficon text" />;
  return <FileIcon className="ficon" />;
}
const kind = (e: Entry) => e.dir ? 'Folder' : e.name.includes('.') ? `${e.name.split('.').pop()!.toUpperCase()} file` : 'File';

type Ask = { type: 'folder' } | { type: 'rename'; entry: Entry } | { type: 'delete'; names: string[] } | { type: 'props'; path: string; entry?: Entry; tab: string } | { type: 'share'; path: string; name: string } | { type: 'give'; path: string; dir: boolean } | { type: 'deleted' };

export function Files({ path }: { path: string }) {
  const me = useMe();
  const { data, error, reload } = useLoad(() => api<Listing>('GET', '/fs', undefined, { path }), [path]);
  const [selected, setSelected] = useState<string[]>([]);
  const [filter, setFilter] = useState('');
  const [menu, setMenu] = useState<MenuState>(null);
  const [ask, setAsk] = useState<Ask>();
  const [drag, setDrag] = useState(false);
  const [progress, setProgress] = useState<{ name: string; count: string; at: Progress }>();
  const watches = useLoad(() => api<Notices>('GET', '/notices'), [path]);
  const watched = !!watches.data?.watches.includes(path);
  const input = useRef<HTMLInputElement>(null);
  const run = useAction();
  const toast = useToast();
  useEffect(() => { setSelected([]); setFilter(''); }, [path]);

  const entries = useMemo(() => (data?.entries ?? []).filter(e => e.name.toLowerCase().includes(filter.toLowerCase())), [data, filter]);
  const child = (name: string) => (path ? `${path}/${name}` : name);
  const parts = path ? path.split('/') : [];
  const chosen = entries.filter(e => selected.includes(e.name));
  const one = chosen.length === 1 ? chosen[0] : undefined;

  const open = (e: Entry) => e.dir ? navigate(filesUrl(child(e.name))) : location.assign(link('/fs/download', { path: child(e.name) }));
  const done = (ok: boolean) => { if (ok) { reload(); setSelected([]); } };

  async function send(files: FileList | File[]) {
    if (!data?.canWrite) return toast('You cannot add files here.', true);
    const list = Array.from(files);
    for (const [i, file] of list.entries()) {
      const count = list.length > 1 ? ` (${i + 1} of ${list.length})` : '';
      const put = (at: Progress) => setProgress({ name: file.name, count, at });
      put({ sent: 0, total: file.size, rate: null, left: null });
      await run(() => upload(path, file, put));
    }
    setProgress(undefined);
    reload();
  }

  function click(e: MouseEvent, entry: Entry) {
    if (e.metaKey || e.ctrlKey) setSelected(s => s.includes(entry.name) ? s.filter(n => n !== entry.name) : [...s, entry.name]);
    else if (e.shiftKey && selected.length) {
      const [a, b] = [entries.findIndex(x => x.name === selected[0]), entries.indexOf(entry)];
      setSelected(entries.slice(Math.min(a, b), Math.max(a, b) + 1).map(x => x.name));
    } else setSelected([entry.name]);
  }

  function items(e: Entry): MenuItem[] {
    const p = child(e.name);
    const list: MenuItem[] = [{ label: e.dir ? 'Open' : 'Download', icon: e.dir ? <FolderOpen size={16} /> : <Download size={16} />, onClick: () => open(e) }];
    if (data?.canWrite && parts.length >= 2) list.push({ label: 'Rename', icon: <Pencil size={16} />, onClick: () => setAsk({ type: 'rename', entry: e }) });
    if (e.dir && me.admin) list.push({ label: 'Share on the network…', icon: <Share2 size={16} />, onClick: () => setAsk({ type: 'share', path: p, name: e.name }) });
    if (!e.dir) list.push({ label: 'Previous versions…', icon: <History size={16} />, onClick: () => setAsk({ type: 'props', path: p, entry: e, tab: 'Previous versions' }) });
    if (data?.canManage) list.push({ label: 'Share…', icon: <Link2 size={16} />, onClick: () => setAsk({ type: 'give', path: p, dir: e.dir }) });
    if (e.dir) list.push({ label: 'Permissions…', icon: <UsersRound size={16} />, onClick: () => setAsk({ type: 'props', path: p, entry: e, tab: 'Security' }) });
    if (data?.canWrite && parts.length >= 2) list.push('sep', { label: 'Delete', icon: <Trash2 size={16} />, danger: true, onClick: () => setAsk({ type: 'delete', names: selected.includes(e.name) ? selected : [e.name] }) });
    list.push('sep', { label: 'Properties', icon: <Info size={16} />, onClick: () => setAsk({ type: 'props', path: p, entry: e, tab: 'General' }) });
    return list;
  }

  const title = parts.length === 0 ? 'All files' : parts.length === 1 ? AREA[parts[0]] : parts[parts.length - 1];
  return (
    <div className="page"
      onDragOver={(e: DragEvent) => { if (data?.canWrite && e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDrag(true); } }}
      onDragLeave={e => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setDrag(false); }}
      onDrop={e => { e.preventDefault(); setDrag(false); send(e.dataTransfer.files); }}>
      <header className="page-head">
        <div>
          <nav className="crumbs" aria-label="Breadcrumb">
            {me.admin ? <a onClick={() => navigate('/files')}><HardDrive size={14} />Server</a> : <span><HardDrive size={14} />Server</span>}
            {parts.map((part, i) => (
              <span key={i}><ChevronRight size={14} /><a onClick={() => navigate(filesUrl(parts.slice(0, i + 1).join('/')))}>{i === 0 ? AREA[part] : part}</a></span>
            ))}
          </nav>
          <h1>{title}</h1>
        </div>
        <div className="search"><Search size={16} /><input placeholder="Search this folder" value={filter} onChange={e => setFilter(e.target.value)}
          title="Press Enter to also search file contents and subfolders"
          onKeyDown={e => e.key === 'Enter' && filter.trim().length >= 2 && navigate(`/search?${new URLSearchParams({ q: filter, in: path })}`)} /></div>
      </header>

      <div className="toolbar">
        <button className="btn primary" disabled={!data?.canWrite} onClick={() => input.current?.click()}><Upload size={16} />Upload</button>
        <input ref={input} type="file" multiple hidden onChange={e => { if (e.target.files) send(e.target.files); e.target.value = ''; }} />
        <button className="btn" disabled={!data?.canWrite} onClick={() => setAsk({ type: 'folder' })}><FolderPlus size={16} />New folder</button>
        <span className="sep" />
        <button className="btn ghost" disabled={!one || one.dir} onClick={() => one && open(one)}><Download size={16} />Download</button>
        <button className="btn ghost" disabled={!one || !data?.canWrite || parts.length < 2} onClick={() => one && setAsk({ type: 'rename', entry: one })}><Pencil size={16} />Rename</button>
        <button className="btn ghost" disabled={!chosen.length || !data?.canWrite || parts.length < 2} onClick={() => setAsk({ type: 'delete', names: selected })}><Trash2 size={16} />Delete</button>
        <span className="grow" />
        {parts.length >= 2 && data && <button className="btn ghost" aria-pressed={watched} title="Notify me when files here change"
          onClick={() => run(() => api('PUT', '/watch', { path, on: !watched }), watched ? 'No longer watching' : 'You will hear about changes here').then(ok => { if (ok) watches.reload(); })}>
          {watched ? <EyeOff size={16} /> : <Eye size={16} />}{watched ? 'Stop watching' : 'Watch'}</button>}
        {data?.canManage && <button className="btn" onClick={() => setAsk({ type: 'give', path: one ? child(one.name) : path, dir: one ? one.dir : true })}><Link2 size={16} />Share</button>}
        {parts.length >= 2 && <button className="btn" onClick={() => setAsk({ type: 'props', path, tab: 'Security' })}><UsersRound size={16} />Permissions</button>}
      </div>

      {progress && <div className="progress" role="status">
        <span>Uploading {progress.name}{progress.count}</span>
        <div><i style={{ width: `${percent(progress.at)}%` }} /></div>
        <small aria-live="off">{transferText(progress.at)}</small>
      </div>}

      <div className={drag ? 'card drop' : 'card'} onClick={e => { if (e.target === e.currentTarget) setSelected([]); }}>
        {!data ? <Loading error={error} /> : entries.length === 0 ? (
          <Empty icon={<FolderOpen size={34} />} title={filter ? 'Nothing matches' : 'This folder is empty'}>{!filter && data.canWrite && 'Drop files here, or use Upload.'}</Empty>
        ) : (
          <table className="files">
            <thead><tr><th>Name</th><th>Date modified</th><th>Type</th><th>Owner</th><th className="num">Size</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {entries.map(e => (
                <tr key={e.name} tabIndex={0} aria-selected={selected.includes(e.name)}
                  onClick={ev => click(ev, e)} onDoubleClick={() => open(e)}
                  onKeyDown={ev => { if (ev.key === 'Enter') open(e); if (ev.key === ' ') { ev.preventDefault(); setSelected([e.name]); } }}
                  onContextMenu={ev => { ev.preventDefault(); if (!selected.includes(e.name)) setSelected([e.name]); setMenu({ x: ev.clientX, y: ev.clientY, items: items(e) }); }}>
                  <td className="name"><div>
                    {icon(e)}
                    <a onClick={ev => { ev.stopPropagation(); open(e); }}>{parts.length === 0 ? AREA[e.name] ?? e.name : e.name}</a>
                    {e.shared && <span className="badge" title="Shared with others"><UsersRound size={12} />Shared</span>}
                    {e.share && <span className="badge gold" title={`Network share \\\\${me.server}\\${e.share}`}><Share2 size={12} />{e.share}</span>}
                  </div></td>
                  <td className="muted">{dateTime(e.modified)}</td>
                  <td className="muted">{kind(e)}</td>
                  <td className="muted">{e.owner}</td>
                  <td className="muted num">{e.dir ? '' : bytes(e.size)}</td>
                  <td className="act"><button className="icon-btn" aria-label={`Actions for ${e.name}`} onClick={ev => { ev.stopPropagation(); const r = ev.currentTarget.getBoundingClientRect(); setSelected([e.name]); setMenu({ x: r.right - 220, y: r.bottom + 4, items: items(e) }); }}><MoreHorizontal size={18} /></button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <footer className="status">
        <span>{entries.length} item{entries.length === 1 ? '' : 's'}{chosen.length > 0 && ` · ${chosen.length} selected`}</span>
        {(data?.canManage || (me.admin && parts.length < 2)) && <button className="plain" onClick={() => setAsk({ type: 'deleted' })}><ArchiveRestore size={14} />Deleted files</button>}
        {data?.smb && <button onClick={() => navigator.clipboard.writeText(data.smb!).then(() => toast('Network path copied'))} title="Copy the network path">{data.smb}<Copy size={13} /></button>}
      </footer>

      <ContextMenu menu={menu} onClose={() => setMenu(null)} />
      {ask?.type === 'folder' && <NameDialog title="New folder" action="Create" initial="New folder" onClose={() => setAsk(undefined)} onSubmit={name => run(() => api('POST', '/fs/mkdir', { path, name })).then(done)} />}
      {ask?.type === 'rename' && <NameDialog title="Rename" action="Rename" initial={ask.entry.name} onClose={() => setAsk(undefined)} onSubmit={name => run(() => api('POST', '/fs/rename', { path: child(ask.entry.name), name })).then(done)} />}
      {ask?.type === 'share' && <NameDialog title={`Share “${ask.name}” on the network`} action="Share" label="Share name" hint={`Appears as \\\\${me.server}\\name. Who can open it is decided by its permissions.`} initial={ask.name.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^[^a-z]+/, '')} onClose={() => setAsk(undefined)} onSubmit={name => run(() => api('POST', '/admin/shares', { name, path: ask.path }), 'Folder shared').then(done)} />}
      {ask?.type === 'delete' && <Confirm danger title="Delete permanently" action="Delete" onClose={() => setAsk(undefined)}
        message={<>Delete {ask.names.length === 1 ? <b>{ask.names[0]}</b> : `${ask.names.length} items`}? This cannot be undone.</>}
        onConfirm={() => run(() => api('POST', '/fs/delete', { paths: ask.names.map(child) }), 'Deleted').then(done)} />}
      {ask?.type === 'deleted' && <DeletedDialog path={path} onClose={() => { setAsk(undefined); reload(); }} />}
      {ask?.type === 'give' && <ShareDialog path={ask.path} isDir={ask.dir} onClose={() => { setAsk(undefined); reload(); }} />}
      {ask?.type === 'props' && <Properties path={ask.path} entry={ask.entry} first={ask.tab} onClose={() => { setAsk(undefined); reload(); }} />}
    </div>
  );
}

function NameDialog({ title, action, initial, label = 'Name', hint, onClose, onSubmit }: {
  title: string; action: string; initial: string; label?: string; hint?: string; onClose: () => void; onSubmit: (name: string) => void;
}) {
  const [name, setName] = useState(initial);
  const submit = () => { if (name.trim()) { onSubmit(name.trim()); onClose(); } };
  return (
    <Dialog title={title} onClose={onClose} width={440} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={submit}>{action}</button>
    </>}>
      <Field label={label} hint={hint}><input value={name} autoFocus onFocus={e => e.target.select()} onChange={e => setName(e.target.value)} onKeyDown={e => e.key === 'Enter' && submit()} /></Field>
    </Dialog>
  );
}

function Properties({ path, entry, first, onClose }: { path: string; entry?: Entry; first: string; onClose: () => void }) {
  const me = useMe();
  const [tab, setTab] = useState(first);
  const name = path.split('/').pop()!;
  const isDir = entry?.dir ?? true;
  return (
    <Dialog title={`${name} Properties`} subtitle={path} icon={isDir ? <Folder size={20} /> : <FileIcon size={20} />} onClose={onClose}
      footer={<button className="btn primary" onClick={onClose}>Close</button>}>
      <Tabs tabs={isDir ? ['General', 'Security'] : ['General', 'Security', 'Previous versions']} value={tab} onChange={setTab} />
      {tab === 'Security' ? <SecurityTab path={path} /> : tab === 'Previous versions' ? <VersionsTab path={path} /> : (
        <dl className="kv">
          <dt>Type</dt><dd>{entry ? kind(entry) : 'Folder'}</dd>
          <dt>Location</dt><dd>{path.split('/').slice(0, -1).join('/') || '/'}</dd>
          {entry && !entry.dir && <><dt>Size</dt><dd>{bytes(entry.size)}</dd></>}
          {entry && <><dt>Modified</dt><dd>{dateTime(entry.modified)}</dd><dt>Owner</dt><dd>{entry.owner}</dd></>}
          {entry?.share && <><dt>Network share</dt><dd><code>{`\\\\${me.server}\\${entry.share}`}</code></dd></>}
        </dl>
      )}
    </Dialog>
  );
}
