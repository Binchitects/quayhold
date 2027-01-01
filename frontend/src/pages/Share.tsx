import { useState } from 'react';
import { Copy, Link2, Plus, Trash2, User as UserIcon, UsersRound } from 'lucide-react';
import { api } from '../api';
import type { Level, LinkInfo, Links, Principal, Security } from '../types';
import { Dialog, Field, Loading, Tabs, useAction, useLoad, useToast } from '../ui';
import { date } from '../format';
import { useMe } from '../app';
import { chosen, ExceptPicker, NOBODY } from '../except';

const TABS = ['People and groups', 'Link', 'Request files'];
const everyone = (p: { kind: string; name: string; display: string }) => (p.kind === 'g' && p.name === 'everyone' ? 'Everyone with an account' : p.display);

/** Sharing one file or folder: with chosen people and groups, or with anyone holding a link. */
export function ShareDialog({ path, isDir, onClose }: { path: string; isDir: boolean; onClose: () => void }) {
  const [tab, setTab] = useState(TABS[0]);
  const name = path.split('/').pop()!;
  return (
    <Dialog title={`Share “${name}”`} subtitle={path} icon={<Link2 size={20} />} onClose={onClose}
      footer={<button className="btn primary" onClick={onClose}>Done</button>}>
      <Tabs tabs={isDir ? TABS : TABS.slice(0, 2)} value={tab} onChange={setTab} />
      {tab === TABS[0] ? <People path={path} isDir={isDir} /> : tab === TABS[1] ? <LinkTab path={path} isDir={isDir} /> : <RequestTab path={path} />}
    </Dialog>
  );
}

function People({ path, isDir }: { path: string; isDir: boolean }) {
  const { data, error, reload } = useLoad(() => api<Security>('GET', '/fs/security', undefined, { path }), [path]);
  const known = useLoad(() => api<Principal[]>('GET', '/principals'), []);
  const principals = known.data ?? [];
  const me = useMe();
  const [except, setExcept] = useState(NOBODY);
  const [who, setWho] = useState('');
  const [level, setLevel] = useState<Level>('read');
  const [days, setDays] = useState('');
  const run = useAction();
  if (!data) return <Loading error={error} />;
  const set = (kind: string, name: string, level: Level | 'remove', done: string, days?: number | null) =>
    run(() => api('PUT', '/fs/security', { path: data.path, kind, name, level, days: days ?? null }), done).then(ok => { if (ok) reload(); });
  const list = data.entries.filter(a => a.source === 'grant' && a.level !== 'none');
  const add = () => {
    const [kind, ...rest] = who.split(':');
    const done = () => { setWho(''); setExcept(NOBODY); known.reload(); };
    if (kind !== 'except') return set(kind, rest.join(':'), level, 'Shared', days ? Number(days) : null).then(done);
    let group = '';
    return run(() => api<{ name: string }>('POST', '/admin/groups', { name: '', except }).then(g => { group = g.name; }), '')
      .then(async ok => { if (ok) await set('g', group, level, 'Shared', days ? Number(days) : null).then(done); });
  };
  return (
    <div className="stack">
      {list.length === 0 ? <p className="muted">Not shared with anyone yet.</p> : (
        <ul className="members">{list.map(a => (
          <li key={`${a.kind}:${a.name}`}>
            {a.kind === 'g' ? <UsersRound size={17} /> : <UserIcon size={17} />}
            <span><strong>{everyone(a)}</strong><small>
              {a.level === 'read' ? 'Can read' : a.level === 'modify' ? 'Can change' : 'Full control'}
              {a.from !== data.path && ` · through ${a.from}`}{a.expires ? ` · until ${date(a.expires)}` : ''}
            </small></span>
            {a.from === data.path && <button className="icon-btn" aria-label={`Stop sharing with ${a.display}`} onClick={() => set(a.kind, a.name, 'remove', 'Stopped sharing')}><Trash2 size={15} /></button>}
          </li>
        ))}</ul>
      )}
      <Field label="Share with">
        <select value={who} onChange={e => setWho(e.target.value)}>
          <option value="">Choose a person or group…</option>
          {principals.filter(p => !p.managed).map(p => <option key={`${p.kind}:${p.name}`} value={`${p.kind}:${p.name}`}>{p.kind === 'g' ? 'Group · ' : ''}{everyone(p)}</option>)}
          {me.admin && <option value="except:">Everyone or some groups, except…</option>}
          {principals.some(p => p.managed) && <optgroup label="Everyone except one">
            {principals.filter(p => p.managed).map(p => <option key={p.name} value={`g:${p.name}`}>{p.display}</option>)}
          </optgroup>}
        </select>
      </Field>
      {who === 'except:' && <ExceptPicker people={principals.filter(p => p.kind === 'u').map(p => ({ uid: p.name, name: p.display }))}
        groups={principals.filter(p => p.kind === 'g' && p.name !== 'everyone' && !p.managed && p.display === p.name).map(p => p.name)} value={except} onChange={setExcept} />}
      <div className="grid2">
        <Field label="They can">
          <select value={level} onChange={e => setLevel(e.target.value as Level)}>
            <option value="read">Read</option>
            <option value="modify">{isDir ? 'Read and change' : 'Read and change contents'}</option>
            {isDir && <option value="full">Full control, including sharing</option>}
          </select>
        </Field>
        <Field label="For how many days" hint="Empty means until you stop it."><input type="number" min="1" max="3650" value={days} onChange={e => setDays(e.target.value)} /></Field>
      </div>
      {!isDir && level === 'modify' && <p className="note">Some programs save by replacing the file, which needs access to its folder. Share the folder if they must edit it with such a program.</p>}
      <button className="btn primary" disabled={!who || (who === 'except:' && !chosen(except))} onClick={add}><Plus size={16} />Share</button>
    </div>
  );
}

export const linkUrl = (l: LinkInfo) => location.origin + l.url;

function LinkTab({ path, isDir }: { path: string; isDir: boolean }) {
  const { data, error, reload } = useLoad(() => api<Links>('GET', '/links', undefined, { path }), [path]);
  const [days, setDays] = useState('7');
  const [password, setPassword] = useState('');
  const run = useAction();
  const toast = useToast();
  const copy = (l: LinkInfo) => navigator.clipboard.writeText(linkUrl(l)).then(() => toast('Link copied'), () => toast('Select the address and copy it.', true));
  if (!data) return <Loading error={error} />;
  if (!data.enabled) return <p className="muted">Your administrator has turned links off.</p>;
  const choices = [1, 7, 30, 90, 365].filter(d => !data.maxDays || d <= data.maxDays);
  const create = () => run(() => api('POST', '/links', { path, days: days ? Number(days) : null, password }), 'Link created').then(ok => { if (ok) { setPassword(''); reload(); } });
  return (
    <div className="stack">
      <p className="muted">Anyone who has the link can {isDir ? 'see and download everything in this folder' : 'download this file'} without signing in. Nobody can change anything with it.</p>
      {data.links.some(l => !l.upload) && <ul className="members">{data.links.filter(l => !l.upload).map(l => (
        <li key={l.id}>
          <Link2 size={17} />
          <span><input readOnly aria-label="Link address" value={linkUrl(l)} onFocus={e => e.target.select()} /><small>By {l.by} · {l.expires ? `until ${date(l.expires)}` : 'no end date'} · {l.downloads} download{l.downloads === 1 ? '' : 's'}{l.protected ? ' · password' : ''}</small></span>
          <button className="icon-btn" aria-label="Copy link" onClick={() => copy(l)}><Copy size={15} /></button>
          <button className="icon-btn" aria-label="Delete link" onClick={() => run(() => api('DELETE', `/links/${l.id}`), 'Link deleted').then(ok => { if (ok) reload(); })}><Trash2 size={15} /></button>
        </li>
      ))}</ul>}
      <div className="row">
        <Field label="The link works for">
          <select value={days} onChange={e => setDays(e.target.value)}>
            {choices.map(d => <option key={d} value={d}>{d === 1 ? '1 day' : `${d} days`}</option>)}
            {!data.maxDays && <option value="">Until deleted</option>}
          </select>
        </Field>
        <Field label="Password (optional)" hint="At least 6 characters.">
          <input type="password" autoComplete="new-password" value={password} onChange={e => setPassword(e.target.value)} />
        </Field>
        <button className="btn primary" disabled={password.length > 0 && password.length < 6} onClick={create}><Link2 size={16} />Create link</button>
      </div>
    </div>
  );
}

/** A link through which people without an account add files to this folder. */
function RequestTab({ path }: { path: string }) {
  const { data, error, reload } = useLoad(() => api<Links>('GET', '/links', undefined, { path }), [path]);
  const [title, setTitle] = useState('');
  const [days, setDays] = useState('7');
  const [password, setPassword] = useState('');
  const [fileMb, setFileMb] = useState('1024');
  const [files, setFiles] = useState('50');
  const run = useAction();
  const toast = useToast();
  const copy = (l: LinkInfo) => navigator.clipboard.writeText(linkUrl(l)).then(() => toast('Link copied'), () => toast('Select the address and copy it.', true));
  if (!data) return <Loading error={error} />;
  if (!data.enabled) return <p className="muted">Your administrator has turned links off.</p>;
  const choices = [1, 7, 30, 90].filter(d => !data.maxDays || d <= data.maxDays);
  const create = () => {
    const upload = { title, maxFileMb: Number(fileMb), maxFiles: Number(files), maxTotalMb: Math.min(1_048_576, Math.max(Number(fileMb), 5120)) };
    return run(() => api('POST', '/links', { path, days: Number(days), password, upload }), 'Request created').then(ok => { if (ok) { setPassword(''); setTitle(''); reload(); } });
  };
  return (
    <div className="stack">
      <p className="muted">Anyone who has the link can add files to this folder without signing in. They cannot see, change or download anything.</p>
      {data.links.some(l => l.upload) && <ul className="members">{data.links.filter(l => l.upload).map(l => (
        <li key={l.id}>
          <Link2 size={17} />
          <span><input readOnly aria-label="Request address" value={linkUrl(l)} onFocus={e => e.target.select()} /><small>{l.upload!.title} · {l.expires ? `until ${date(l.expires)}` : 'no end date'} · {l.upload!.files} of {l.upload!.maxFiles} files{l.protected ? ' · password' : ''}</small></span>
          <button className="icon-btn" aria-label="Copy link" onClick={() => copy(l)}><Copy size={15} /></button>
          <button className="icon-btn" aria-label="Delete request" onClick={() => run(() => api('DELETE', `/links/${l.id}`), 'Request deleted').then(ok => { if (ok) reload(); })}><Trash2 size={15} /></button>
        </li>
      ))}</ul>}
      <Field label="What are you asking for?" hint="Shown to whoever opens the link, instead of the folder's name."><input value={title} maxLength={120} onChange={e => setTitle(e.target.value)} placeholder="Signed contracts" /></Field>
      <div className="grid2">
        <Field label="Largest file (MB)"><input type="number" min="1" max="102400" value={fileMb} onChange={e => setFileMb(e.target.value)} /></Field>
        <Field label="Most files"><input type="number" min="1" max="1000" value={files} onChange={e => setFiles(e.target.value)} /></Field>
        <Field label="The link works for">
          <select value={days} onChange={e => setDays(e.target.value)}>
            {choices.map(d => <option key={d} value={d}>{d === 1 ? '1 day' : `${d} days`}</option>)}
          </select>
        </Field>
        <Field label="Password (optional)" hint="At least 6 characters."><input type="password" autoComplete="new-password" value={password} onChange={e => setPassword(e.target.value)} /></Field>
      </div>
      <button className="btn primary" disabled={!title.trim() || (password.length > 0 && password.length < 6)} onClick={create}><Link2 size={16} />Create request</button>
    </div>
  );
}
