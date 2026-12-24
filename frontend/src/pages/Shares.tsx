import { useState } from 'react';
import { FolderOpen, FolderTree, Plus, RefreshCw, Share2, Trash2 } from 'lucide-react';
import { api } from '../api';
import { navigate } from '../router';
import type { LinkInfo, Share, SharesData } from '../types';
import { CheckBox, Confirm, Dialog, Empty, Field, Loading, Tabs, useAction, useLoad } from '../ui';
import { date, dateTime } from '../format';
import { LEVEL_NAME } from './Security';

const folderUrl = (path: string) => `/files${path ? `/${path.split('/').map(encodeURIComponent).join('/')}` : ''}`;

export function Shares() {
  const { data, error, reload } = useLoad(() => api<SharesData>('GET', '/admin/shares'), []);
  const [tab, setTab] = useState('Shares');
  const [open, setOpen] = useState<Share>();
  const [creating, setCreating] = useState(false);
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;
  const h = data.health;
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Shared folders</h1></div></header>
      <div className="toolbar">
        <button className="btn primary" onClick={() => setCreating(true)}><Plus size={16} />New share</button>
        <span className="grow" />
        <button className="btn" onClick={() => run(() => api('POST', '/admin/reconcile'), 'Permissions checked and re-applied').then(reload)}><RefreshCw size={16} />Check permissions now</button>
      </div>
      <Tabs tabs={['Shares', 'Who has access', 'Links', 'Health']} value={tab} onChange={setTab} />
      {tab === 'Shares' && <div className="card">
        <table>
          <thead><tr><th>Share name</th><th>Folder</th><th>Status</th><th className="num">Connections</th><th aria-label="Actions" /></tr></thead>
          <tbody>{data.shares.map(s => (
            <tr key={s.name} tabIndex={0} onDoubleClick={() => !s.builtin && setOpen(s)} onKeyDown={e => e.key === 'Enter' && !s.builtin && setOpen(s)}>
              <td className="name"><div><span className="obj">{s.builtin ? <FolderTree size={17} /> : <Share2 size={17} />}</span><span><strong>{s.name}</strong><small>{`\\\\${data.server}\\${s.name}`}{s.comment && ` · ${s.comment}`}</small></span></div></td>
              <td className="muted">{s.path ? <a onClick={() => navigate(folderUrl(s.path))}>{s.path}</a> : s.name === 'files$' ? 'all data' : 'the user’s own folder'}</td>
              <td><span className="chips tight">
                {s.builtin ? <span className="pill">Built in</span> : s.missing ? <span className="pill bad">Folder missing</span> : <span className={s.enabled ? 'pill good' : 'pill bad'}>{s.enabled ? 'Shared' : 'Off'}</span>}
                {s.hidden && <span className="pill">Hidden</span>}{s.readOnly && <span className="pill">Read-only</span>}
              </span></td>
              <td className="num muted">{s.connections}</td>
              <td className="act">{!s.builtin && <button className="btn small ghost" onClick={() => setOpen(s)}>Properties</button>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>}
      {tab === 'Who has access' && <div className="card">
        {data.rules.length === 0 ? <Empty icon={<FolderOpen size={34} />} title="Nothing is shared yet">Open a folder and choose Permissions to give someone access.</Empty> : (
          <table>
            <thead><tr><th>Folder</th><th>User or group</th><th>Permission</th><th>Added by</th><th>Ends</th></tr></thead>
            <tbody>{data.rules.map(r => (
              <tr key={`${r.path}|${r.kind}|${r.name}`}>
                <td><a onClick={() => navigate(folderUrl(r.path))}>{r.path}</a></td>
                <td>{r.kind === 'g' ? 'Group ' : ''}{r.name}</td>
                <td><span className={r.level === 'none' ? 'pill bad' : 'pill'}>{LEVEL_NAME[r.level]}</span></td>
                <td className="muted">{r.by}</td>
                <td className="muted">{r.expires ? date(r.expires) : '—'}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>}
      {tab === 'Links' && <LinkList />}
      {tab === 'Health' && <section className="card pad">
        {!h ? <p className="muted">Permissions have not been checked since the server started.</p> : <>
          <p><span className={h.error ? 'pill bad' : h.fixed.length ? 'pill warn' : 'pill good'}>{h.error ? 'Problem' : h.fixed.length ? 'Corrected' : 'In sync'}</span> Checked {dateTime(h.at)}, {h.folders} folders.</p>
          {h.error && <div className="alert">{h.error}</div>}
          {h.fixed.map(f => <p key={f} className="muted">Corrected: <code>{f}</code></p>)}
          {h.pruned.map(f => <p key={f} className="muted">Removed rule: {f}</p>)}
        </>}
        <p className="muted">Network drives and the web read the same file permissions, rebuilt from the rules set here.</p>
      </section>}
      {open && <ShareProperties share={open} server={data.server} onClose={() => { setOpen(undefined); reload(); }} />}
      {creating && <NewShare onClose={() => { setCreating(false); reload(); }} />}
    </div>
  );
}

function NewShare({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('');
  const [comment, setComment] = useState('');
  const run = useAction();
  return (
    <Dialog title="New shared folder" icon={<Share2 size={20} />} onClose={onClose} width={480} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!name} onClick={() => run(() => api('POST', '/admin/shares', { name, comment }), 'Share created. Set who can open it under Properties.').then(ok => ok && onClose())}>Create share</button>
    </>}>
      <div className="stack">
        <Field label="Share name" hint="Lower-case letters, numbers, dash and underscore."><input autoFocus value={name} onChange={e => setName(e.target.value.toLowerCase())} /></Field>
        <Field label="Description"><input value={comment} onChange={e => setComment(e.target.value)} /></Field>
        <p className="muted">This creates a new folder. To share a folder that already exists, right-click it in All files and choose “Share on the network”.</p>
      </div>
    </Dialog>
  );
}

function ShareProperties({ share, server, onClose }: { share: Share; server: string; onClose: () => void }) {
  const [f, setF] = useState(share);
  const [asking, setAsking] = useState(false);
  const run = useAction();
  const url = `/admin/shares/${encodeURIComponent(share.name)}`;
  const path = share.path;
  return (
    <Dialog title={`${share.name} Properties`} subtitle={`\\\\${server}\\${share.name}`} icon={<Share2 size={20} />} onClose={onClose} footer={<>
      <button className="btn danger-text" onClick={() => setAsking(true)}><Trash2 size={16} />Stop sharing</button>
      <span className="grow" />
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={() => run(() => api('PUT', url, {
        comment: f.comment, enabled: f.enabled, hidden: f.hidden, readOnly: f.readOnly, hostsAllow: f.hostsAllow, maxConnections: f.maxConnections,
      }), 'Saved').then(ok => ok && onClose())}>Apply</button>
    </>}>
      <div className="stack">
        <Field label="Folder"><input value={path} readOnly /></Field>
        <div className="row">
          <button className="btn" onClick={() => { onClose(); navigate(folderUrl(path)); }}><FolderOpen size={16} />Open folder and permissions</button>
        </div>
        <Field label="Description"><input value={f.comment} onChange={e => setF({ ...f, comment: e.target.value })} /></Field>
        <fieldset><legend>Sharing</legend>
          <CheckBox label="Share this folder" checked={f.enabled} onChange={enabled => setF({ ...f, enabled })} />
          <CheckBox label="Hide from network browsing" checked={f.hidden} onChange={hidden => setF({ ...f, hidden })} />
          <CheckBox label="Read-only for everyone" checked={f.readOnly} onChange={readOnly => setF({ ...f, readOnly })} />
        </fieldset>
        <div className="grid2">
          <Field label="User limit" hint="0 means no limit."><input type="number" min={0} max={10000} value={f.maxConnections} onChange={e => setF({ ...f, maxConnections: Number(e.target.value) })} /></Field>
          <Field label="Allowed computers" hint="Addresses or ranges; empty allows any."><input value={f.hostsAllow} placeholder="192.168.1.0/24" onChange={e => setF({ ...f, hostsAllow: e.target.value })} /></Field>
        </div>
      </div>
      {asking && <Confirm danger title={`Stop sharing ${share.name}?`} action="Stop sharing" onClose={() => setAsking(false)}
        message={share.path === `shares/${share.name}` ? 'The folder was created for this share and is moved to the archive.' : 'The folder and its files stay where they are.'}
        onConfirm={() => run(() => api('DELETE', url), 'Share removed').then(ok => ok && onClose())} />}
    </Dialog>
  );
}

/** Every link that opens something without signing in. */
function LinkList() {
  const { data, error, reload } = useLoad(() => api<LinkInfo[]>('GET', '/admin/links'), []);
  const run = useAction();
  return (
    <div className="card">
      {!data ? <Loading error={error} /> : data.length === 0 ? <p className="muted pad">There are no links.</p> : (
        <table>
          <thead><tr><th>Shared</th><th>By</th><th>Ends</th><th className="num">Used</th><th className="act" /></tr></thead>
          <tbody>{data.map(l => (
            <tr key={l.id}>
              <td className="name"><div><span>{l.path.split('/').pop()}<small>{l.path}{l.upload ? ' · upload request' : ''}</small></span></div></td>
              <td className="muted">{l.by}</td>
              <td className="muted">{l.expires ? date(l.expires) : 'No end date'}</td>
              <td className="num">{l.upload ? `${l.upload.files} received` : l.downloads}</td>
              <td className="act"><button className="btn small" onClick={() => run(() => api('DELETE', `/links/${l.id}`), 'Link deleted').then(ok => { if (ok) reload(); })}>Delete</button></td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </div>
  );
}
