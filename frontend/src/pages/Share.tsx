import { useState } from 'react';
import { Copy, Link2, Plus, Trash2, User as UserIcon, UsersRound } from 'lucide-react';
import { api } from '../api';
import type { Level, LinkInfo, Links, Principal, Security } from '../types';
import { Dialog, Field, Loading, Tabs, useAction, useLoad, useToast } from '../ui';
import { date } from '../format';

const TABS = ['People and groups', 'Link'];
const everyone = (p: { kind: string; name: string; display: string }) => (p.kind === 'g' && p.name === 'everyone' ? 'Everyone with an account' : p.display);

/** Sharing one file or folder: with chosen people and groups, or with anyone holding a link. */
export function ShareDialog({ path, isDir, onClose }: { path: string; isDir: boolean; onClose: () => void }) {
  const [tab, setTab] = useState(TABS[0]);
  const name = path.split('/').pop()!;
  return (
    <Dialog title={`Share “${name}”`} subtitle={path} icon={<Link2 size={20} />} onClose={onClose}
      footer={<button className="btn primary" onClick={onClose}>Done</button>}>
      <Tabs tabs={TABS} value={tab} onChange={setTab} />
      {tab === TABS[0] ? <People path={path} isDir={isDir} /> : <LinkTab path={path} isDir={isDir} />}
    </Dialog>
  );
}

function People({ path, isDir }: { path: string; isDir: boolean }) {
  const { data, error, reload } = useLoad(() => api<Security>('GET', '/fs/security', undefined, { path }), [path]);
  const principals = useLoad(() => api<Principal[]>('GET', '/principals'), []).data ?? [];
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
    set(kind, rest.join(':'), level, 'Shared', days ? Number(days) : null).then(() => setWho(''));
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
          {principals.map(p => <option key={`${p.kind}:${p.name}`} value={`${p.kind}:${p.name}`}>{p.kind === 'g' ? 'Group · ' : ''}{everyone(p)}</option>)}
        </select>
      </Field>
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
      <button className="btn primary" disabled={!who} onClick={add}><Plus size={16} />Share</button>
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
      {data.links.length > 0 && <ul className="members">{data.links.map(l => (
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
