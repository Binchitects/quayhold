import { useState } from 'react';
import { Plus, Search, ShieldQuestion, Trash2, User as UserIcon, UsersRound } from 'lucide-react';
import { api } from '../api';
import type { Ace, Effective, Level, Principal, Security } from '../types';
import { CheckBox, Loading, useAction, useLoad } from '../ui';
import { date } from '../format';

/** The permission rows of the Windows Security tab, and the level each one needs. */
const RIGHTS: [string, Level[]][] = [
  ['Full control', ['full']],
  ['Modify', ['full', 'modify']],
  ['Read & execute', ['full', 'modify', 'read']],
  ['List folder contents', ['full', 'modify', 'read']],
  ['Read', ['full', 'modify', 'read']],
  ['Write', ['full', 'modify']],
];
export const LEVEL_NAME: Record<Level, string> = { full: 'Full control', modify: 'Modify', read: 'Read', none: 'No access' };
const SOURCE = { owner: 'Owner', group: 'Group folder', admins: 'Administrators', grant: '' };

export function SecurityTab({ path }: { path: string }) {
  const { data, error, reload } = useLoad(() => api<Security>('GET', '/fs/security', undefined, { path }), [path]);
  const principals = useLoad(() => api<Principal[]>('GET', '/principals'), []);
  const [picked, setPicked] = useState('');
  const [adding, setAdding] = useState('');
  const [days, setDays] = useState('');
  const [who, setWho] = useState('');
  const [effective, setEffective] = useState<Effective>();
  const run = useAction();
  if (!data) return <Loading error={error} />;

  const key = (a: { kind: string; name: string }) => `${a.kind}:${a.name}`;
  const selected: Ace | undefined = data.entries.find(a => key(a) === picked) ?? data.entries[0];
  const inherited = selected && selected.from !== data.path;
  const builtin = selected && selected.source !== 'grant';
  const editable = data.canManage && data.isDir;

  const set = (kind: string, name: string, level: Level | 'remove', done: string) =>
    run(() => api('PUT', '/fs/security', { path: data.path, kind, name, level, days: days ? Number(days) : null }), done).then(ok => { if (ok) reload(); return ok; });

  return (
    <div className="security">
      <div className="listbox" role="listbox" aria-label="Group or user names">
        {data.entries.map(a => (
          <button key={key(a)} role="option" aria-selected={selected && key(a) === key(selected)} onClick={() => setPicked(key(a))}>
            {a.kind === 'g' ? <UsersRound size={17} /> : <UserIcon size={17} />}
            <span><strong>{a.display}</strong> <small>{a.name}</small></span>
            <em className={`level ${a.level}`}>{LEVEL_NAME[a.level]}</em>
          </button>
        ))}
      </div>
      {selected && (
        <>
          <div className="perm-head"><span>Permissions for {selected.display}</span><span>Allow</span><span>Deny</span></div>
          <div className="perms">
            {RIGHTS.map(([label, levels]) => {
              const pick: Level = levels.includes('read') ? 'read' : levels.includes('modify') ? 'modify' : 'full';
              const on = levels.includes(selected.level);
              return (
                <div key={label}>
                  <span>{label}</span>
                  <CheckBox label="" checked={on} disabled={!editable || builtin}
                    onChange={v => set(selected.kind, selected.name, v ? pick : pick === 'full' ? 'modify' : pick === 'modify' ? 'read' : 'none', 'Permissions saved')} />
                  <CheckBox label="" checked={selected.level === 'none'} disabled={!editable || builtin}
                    onChange={v => set(selected.kind, selected.name, v ? 'none' : 'read', 'Permissions saved')} />
                </div>
              );
            })}
          </div>
          <p className="note">
            {builtin ? `${SOURCE[selected.source]} permissions are built in and cannot be changed.`
              : inherited ? <>Inherited from <b>{selected.from}</b>. Changing it here creates a rule for this folder only.</>
                : <>Set on this folder{selected.by && ` by ${selected.by}`}{selected.expires && `, ends ${date(selected.expires)}`}.</>}
            {editable && !builtin && !inherited && (
              <button className="btn small danger-text" onClick={() => set(selected.kind, selected.name, 'remove', 'Removed')}><Trash2 size={15} />Remove</button>
            )}
          </p>
        </>
      )}
      {editable && (
        <div className="row add">
          <select value={adding} onChange={e => setAdding(e.target.value)} aria-label="Add user or group">
            <option value="">Add a user or group…</option>
            {principals.data?.filter(p => !data.entries.some(a => key(a) === key(p))).map(p => <option key={key(p)} value={key(p)}>{p.kind === 'g' ? 'Group: ' : ''}{p.display} ({p.name})</option>)}
          </select>
          <input type="number" min={1} max={3650} placeholder="Days (no end)" value={days} onChange={e => setDays(e.target.value)} aria-label="Ends after days" />
          <button className="btn" disabled={!adding} onClick={() => {
            const [kind, ...rest] = adding.split(':');
            set(kind, rest.join(':'), 'read', 'Added with Read access').then(ok => { if (ok) { setPicked(adding); setAdding(''); } });
          }}><Plus size={16} />Add</button>
        </div>
      )}
      {data.canManage && (
        <div className="effective">
          <h3><ShieldQuestion size={16} />Effective access</h3>
          <div className="row">
            <select value={who} onChange={e => { setWho(e.target.value); setEffective(undefined); }} aria-label="User to check">
              <option value="">Choose a user…</option>
              {principals.data?.filter(p => p.kind === 'u').map(p => <option key={p.name} value={p.name}>{p.display}</option>)}
            </select>
            <button className="btn" disabled={!who} onClick={() => run(async () => setEffective(await api('GET', '/fs/effective', undefined, { path: data.path, user: who })))}><Search size={16} />Check</button>
          </div>
          {effective && (
            <p className="chips">
              <span className={effective.read ? 'pill good' : 'pill bad'}>{effective.read ? 'Can read' : 'Cannot read'}</span>
              <span className={effective.write ? 'pill good' : 'pill'}>{effective.write ? 'Can change' : 'Cannot change'}</span>
              {effective.full && <span className="pill gold">Manages permissions</span>}
              {effective.via.map(v => <span key={v} className="pill">{v}</span>)}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
