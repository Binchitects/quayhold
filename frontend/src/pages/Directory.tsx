import { useState, type ReactNode } from 'react';
import {
  Ban, Building2, ChevronDown, CircleCheck, Download, FolderInput, Globe2, Info, KeyRound, LockOpen, Plus, Search, Trash2, Upload, User as UserIcon, UserPlus, UsersRound, ShieldOff,
} from 'lucide-react';
import { api, link } from '../api';
import type { Attributes, DirectoryData, Group, Ou, User, UserState } from '../types';
import { Avatar, CheckBox, Confirm, ContextMenu, Dialog, Empty, Field, Loading, Tabs, useAction, useLoad, type MenuItem, type MenuState } from '../ui';
import { date, dateTime } from '../format';
import { useMe } from '../app';
import { chosen, ExceptPicker, NOBODY } from '../except';

const STATE: Record<UserState, [string, string]> = {
  active: ['Enabled', 'good'], disabled: ['Disabled', 'bad'], locked: ['Locked out', 'warn'], expired: ['Expired', 'bad'], mustChange: ['Must change password', 'warn'],
};
export const StateBadge = ({ state }: { state: UserState }) => <span className={`pill ${STATE[state][1]}`}>{STATE[state][0]}</span>;

const GROUPS = '#groups';
/** The server's own "everyone except" group of each user and group, kept apart so as not to crowd the rest. */
const AUTO = '#auto';
type Ask =
  | { type: 'newUser' } | { type: 'newGroup' } | { type: 'newOu' } | { type: 'import' }
  | { type: 'user'; uid: string; tab?: string } | { type: 'group'; name: string } | { type: 'ou'; dn: string }
  | { type: 'password'; uid: string } | { type: 'move'; uid: string }
  | { type: 'confirm'; title: string; message: ReactNode; action: string; run: () => Promise<unknown>; done: string };

export function Directory() {
  const me = useMe();
  const { data, error, reload } = useLoad(() => api<DirectoryData>('GET', '/admin/directory'), []);
  const [at, setAt] = useState<string>();
  const [query, setQuery] = useState('');
  const [menu, setMenu] = useState<MenuState>(null);
  const [ask, setAsk] = useState<Ask>();
  const [picked, setPicked] = useState('');
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;

  const here = at ?? data.root;
  const close = () => setAsk(undefined);
  const act = (f: () => Promise<unknown>, done: string) => run(f, done).then(ok => { reload(); return ok; });
  const path = (uid: string) => `/admin/users/${encodeURIComponent(uid)}`;
  const q = query.trim().toLowerCase();
  const matches = (...s: string[]) => s.some(x => x.toLowerCase().includes(q));
  const ous = q ? [] : data.ous.filter(o => o.parent === here);
  const users = data.users.filter(u => q ? matches(u.uid, u.name, u.mail, u.department) : u.ou === here);
  const groups = q ? data.groups.filter(g => matches(g.name, g.description, g.label ?? ''))
    : here === GROUPS || here === AUTO ? data.groups.filter(g => g.managed === (here === AUTO)) : [];
  const current = data.ous.find(o => o.dn === here);

  const userMenu = (u: User): MenuItem[] => [
    { label: 'Reset password…', icon: <KeyRound size={16} />, onClick: () => setAsk({ type: 'password', uid: u.uid }) },
    ...(data.twoFactor.includes(u.uid) && u.uid !== me.uid ? [{ label: 'Reset two-step sign-in', icon: <ShieldOff size={16} />, onClick: () => setAsk({ type: 'confirm', title: `Reset two-step sign-in for ${u.name}?`, message: 'Their authenticator app and recovery codes stop working, and their password alone signs them in until they set it up again.', action: 'Reset', run: () => api('DELETE', `${path(u.uid)}/two-factor`), done: 'Two-step sign-in reset' }) } as MenuItem] : []),
    { label: 'Add to a group…', icon: <UsersRound size={16} />, onClick: () => setAsk({ type: 'user', uid: u.uid, tab: 'Member Of' }) },
    { label: 'Move…', icon: <FolderInput size={16} />, onClick: () => setAsk({ type: 'move', uid: u.uid }) },
    ...(u.locked ? [{ label: 'Unlock account', icon: <LockOpen size={16} />, onClick: () => act(() => api('PATCH', path(u.uid), { unlock: true }), 'Account unlocked') } as MenuItem] : []),
    ...(u.uid === me.uid ? [] : [
      { label: u.disabled ? 'Enable account' : 'Disable account', icon: u.disabled ? <CircleCheck size={16} /> : <Ban size={16} />, onClick: () => act(() => api('PATCH', path(u.uid), { disabled: !u.disabled }), u.disabled ? 'Account enabled' : 'Account disabled') } as MenuItem,
      'sep' as const,
      { label: 'Delete', icon: <Trash2 size={16} />, danger: true, onClick: () => setAsk({ type: 'confirm', title: `Delete ${u.name}?`, message: 'The account is removed and its personal folder is moved to the archive.', action: 'Delete', run: () => api('DELETE', path(u.uid)), done: 'User deleted' }) } as MenuItem,
    ]),
    'sep',
    { label: 'Properties', icon: <Info size={16} />, onClick: () => setAsk({ type: 'user', uid: u.uid }) },
  ];
  const groupMenu = (g: Group): MenuItem[] => [
    { label: 'Properties', icon: <Info size={16} />, onClick: () => setAsk({ type: 'group', name: g.name }) },
    ...(g.builtin || g.managed ? [] : ['sep' as const, { label: 'Delete', icon: <Trash2 size={16} />, danger: true, onClick: () => setAsk({ type: 'confirm', title: `Delete group ${g.name}?`, message: 'Its group folder is moved to the archive and its permissions are removed.', action: 'Delete', run: () => api('DELETE', `/admin/groups/${encodeURIComponent(g.name)}`), done: 'Group deleted' }) } as MenuItem]),
  ];
  const ouMenu = (o: Ou): MenuItem[] => [
    { label: 'Properties', icon: <Info size={16} />, onClick: () => setAsk({ type: 'ou', dn: o.dn }) },
    { label: 'Export (LDIF)', icon: <Download size={16} />, onClick: () => location.assign(link('/admin/directory.ldif', { dn: o.dn })) },
    ...(o.parent ? ['sep' as const, { label: 'Delete', icon: <Trash2 size={16} />, danger: true, onClick: () => setAsk({ type: 'confirm', title: `Delete ${o.name}?`, message: 'Only an empty unit can be deleted.', action: 'Delete', run: () => api('DELETE', '/admin/ous', undefined, { dn: o.dn }).then(() => setAt(undefined)), done: 'Unit deleted' }) } as MenuItem] : []),
  ];
  const context = (items: MenuItem[], key: string) => (e: React.MouseEvent) => { e.preventDefault(); setPicked(key); setMenu({ x: e.clientX, y: e.clientY, items }); };

  const node = (o: Ou, depth: number): ReactNode => (
    <div key={o.dn}>
      <button style={{ paddingLeft: 12 + depth * 18 }} className={!q && here === o.dn ? 'on' : ''} onClick={() => { setAt(o.dn); setQuery(''); }} onContextMenu={context(ouMenu(o), o.dn)}>
        <Building2 size={16} />{o.name}<em>{data.users.filter(u => u.ou === o.dn).length}</em>
      </button>
      {data.ous.filter(c => c.parent === o.dn).map(c => node(c, depth + 1))}
    </div>
  );

  const row = (key: string, avatar: ReactNode, name: string, sub: string, type: string, extra: ReactNode, open: () => void, items: MenuItem[]) => (
    <tr key={key} tabIndex={0} aria-selected={picked === key} onClick={() => setPicked(key)} onDoubleClick={open}
      onKeyDown={e => e.key === 'Enter' && open()} onContextMenu={context(items, key)}>
      <td className="name"><div>{avatar}<span><a onClick={open}>{name}</a><small>{sub}</small></span></div></td>
      <td className="muted">{type}</td>
      <td>{extra}</td>
      <td className="act"><button className="btn small ghost" onClick={e => { const r = e.currentTarget.getBoundingClientRect(); setPicked(key); setMenu({ x: r.right - 220, y: r.bottom + 4, items }); }}>Actions<ChevronDown size={14} /></button></td>
    </tr>
  );

  return (
    <div className="page">
      <header className="page-head">
        <div><div className="crumbs"><span>Administration</span></div><h1>Users and groups</h1></div>
        <div className="search"><Search size={16} /><input placeholder="Find people and groups" value={query} onChange={e => setQuery(e.target.value)} /></div>
      </header>
      <div className="toolbar">
        <button className="btn primary" onClick={() => setAsk({ type: 'newUser' })}><UserPlus size={16} />New user</button>
        <button className="btn" onClick={() => setAsk({ type: 'newGroup' })}><UsersRound size={16} />New group</button>
        <button className="btn" onClick={() => setAsk({ type: 'newOu' })}><Plus size={16} />New unit</button>
        <span className="grow" />
        <button className="btn ghost" onClick={() => setAsk({ type: 'import' })}><Upload size={16} />Import</button>
        <button className="btn ghost" onClick={() => location.assign(link('/admin/users.csv'))}><Download size={16} />Export</button>
      </div>
      <div className="split">
        <div className="card tree" role="tree">
          <div className="tree-root"><Globe2 size={16} />{data.domain}</div>
          {data.ous.filter(o => !o.parent).map(o => node(o, 0))}
          <button style={{ paddingLeft: 12 }} className={!q && here === GROUPS ? 'on' : ''} onClick={() => { setAt(GROUPS); setQuery(''); }}><UsersRound size={16} />Groups<em>{data.groups.filter(g => !g.managed).length}</em></button>
          <button style={{ paddingLeft: 12 }} className={!q && here === AUTO ? 'on' : ''} onClick={() => { setAt(AUTO); setQuery(''); }}><UsersRound size={16} />Everyone except…<em>{data.groups.filter(g => g.managed).length}</em></button>
        </div>
        <div className="card">
          {ous.length + users.length + groups.length === 0 ? (
            <Empty icon={<UsersRound size={34} />} title={q ? 'Nothing matches' : 'This unit is empty'}>{!q && 'Use New user to add someone here.'}</Empty>
          ) : (
            <table className="objects">
              <thead><tr><th>Name</th><th>Type</th><th>Status</th><th aria-label="Actions" /></tr></thead>
              <tbody>
                {ous.map(o => row(o.dn, <span className="obj"><Building2 size={17} /></span>, o.name, o.description || 'Organisational unit', 'Unit', null, () => setAt(o.dn), ouMenu(o)))}
                {groups.map(g => row(`g:${g.name}`, <span className="obj"><UsersRound size={17} /></span>, g.name, g.label ?? g.description, g.except ? 'Automatic group' : 'Security group', <span className="muted">{g.members.length} member{g.members.length === 1 ? '' : 's'}</span>, () => setAsk({ type: 'group', name: g.name }), groupMenu(g)))}
                {users.map(u => row(`u:${u.uid}`, <Avatar name={u.name} />, u.name, [u.uid, u.title].filter(Boolean).join(' · '), 'User', <StateBadge state={u.state} />, () => setAsk({ type: 'user', uid: u.uid }), userMenu(u)))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <ContextMenu menu={menu} onClose={() => setMenu(null)} />
      {ask?.type === 'user' && data.users.find(u => u.uid === ask.uid) && <UserProperties user={data.users.find(u => u.uid === ask.uid)!} data={data} first={ask.tab ?? 'General'} onClose={close} act={act} />}
      {ask?.type === 'group' && data.groups.find(g => g.name === ask.name) && <GroupProperties group={data.groups.find(g => g.name === ask.name)!} users={data.users} hasExcept={data.groups.some(x => x.managed && !!x.except?.groups.includes(ask.name))} onClose={close} act={act} />}
      {ask?.type === 'newUser' && <NewUser ou={current?.dn ?? data.root} ous={data.ous} onClose={close} act={act} />}
      {ask?.type === 'newGroup' && <NewGroup data={data} onClose={close} act={act} />}
      {ask?.type === 'newOu' && <NewOu parent={current?.dn ?? data.root} ous={data.ous} onClose={close} act={act} />}
      {ask?.type === 'ou' && <OuProperties ou={data.ous.find(o => o.dn === ask.dn)!} onClose={close} act={act} />}
      {ask?.type === 'password' && <ResetPassword uid={ask.uid} onClose={close} act={act} />}
      {ask?.type === 'move' && <Move user={data.users.find(u => u.uid === ask.uid)!} ous={data.ous} onClose={close} act={act} />}
      {ask?.type === 'import' && <Import ous={data.ous} ou={current?.dn ?? data.root} onClose={close} onDone={reload} />}
      {ask?.type === 'confirm' && <Confirm danger title={ask.title} message={ask.message} action={ask.action} onClose={close} onConfirm={() => act(ask.run, ask.done)} />}
    </div>
  );
}

type Act = (f: () => Promise<unknown>, done: string) => Promise<boolean>;

const OuSelect = ({ ous, value, onChange }: { ous: Ou[]; value: string; onChange: (v: string) => void }) => {
  const trail = (o: Ou): string => { const p = ous.find(x => x.dn === o.parent); return p ? `${trail(p)} / ${o.name}` : o.name; };
  return <select value={value} onChange={e => onChange(e.target.value)}>{ous.map(o => <option key={o.dn} value={o.dn}>{trail(o)}</option>)}</select>;
};

const buttons = (onClose: () => void, ok: ReactNode) => <><button className="btn" onClick={onClose}>Cancel</button>{ok}</>;
const day = (t: number | null) => t ? new Date(t * 1000).toISOString().slice(0, 10) : '';

function UserProperties({ user, data, first, onClose, act }: { user: User; data: DirectoryData; first: string; onClose: () => void; act: Act }) {
  const me = useMe();
  const [tab, setTab] = useState(first);
  const [f, setF] = useState(user);
  const [joining, setJoining] = useState('');
  const url = `/admin/users/${encodeURIComponent(user.uid)}`;
  const put = <K extends keyof User>(k: K) => (v: User[K]) => setF(x => ({ ...x, [k]: v }));
  const text = (k: 'name' | 'mail' | 'phone' | 'title' | 'department' | 'office' | 'description', label: string, type = 'text') =>
    <Field label={label}><input type={type} value={f[k]} onChange={e => put(k)(e.target.value)} /></Field>;
  const save = () => act(() => api('PATCH', url, {
    name: f.name, mail: f.mail, phone: f.phone, title: f.title, department: f.department, office: f.office, description: f.description, manager: f.manager,
    mustChange: f.mustChange, cannotChange: f.cannotChange, neverExpires: f.neverExpires, disabled: f.disabled, expires: f.expires,
  }), 'Saved').then(ok => ok && onClose());
  const changed = JSON.stringify(f) !== JSON.stringify(user);
  const self = user.uid === me.uid;
  const member = (group: string, add: boolean) => act(() => api('PUT', `/admin/groups/${encodeURIComponent(group)}/members`, { [add ? 'add' : 'remove']: [user.uid] }), add ? `Added to ${group}` : `Removed from ${group}`);

  return (
    <Dialog title={`${user.name} Properties`} subtitle={`${user.uid}@${data.domain}`} icon={<Avatar name={user.name} size={38} />} onClose={onClose} width={620}
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!changed} onClick={save}>Apply</button>
      </>}>
      <Tabs tabs={['General', 'Account', 'Organization', 'Member Of', 'Object', 'Attributes']} value={tab} onChange={setTab} />
      {tab === 'General' && <div className="grid2">{text('name', 'Full name')}{text('mail', 'E-mail', 'email')}{text('phone', 'Telephone')}{text('office', 'Office')}<div className="span2">{text('description', 'Description')}</div></div>}
      {tab === 'Organization' && <div className="grid2">{text('title', 'Job title')}{text('department', 'Department')}
        <Field label="Manager"><select value={f.manager} onChange={e => put('manager')(e.target.value)}><option value="">None</option>{data.users.filter(u => u.uid !== user.uid).map(u => <option key={u.uid} value={u.uid}>{u.name}</option>)}</select></Field></div>}
      {tab === 'Account' && <div className="stack">
        <Field label="User logon name"><input value={user.uid} readOnly /></Field>
        {user.locked && <div className="alert warn"><LockOpen size={17} />This account is locked out after failed sign-ins.<button className="btn small" onClick={() => act(() => api('PATCH', url, { unlock: true }), 'Account unlocked').then(ok => ok && onClose())}>Unlock</button></div>}
        <fieldset>
          <legend>Account options</legend>
          <CheckBox label="User must change password at next sign-in" checked={f.mustChange} disabled={f.neverExpires} onChange={v => setF(x => ({ ...x, mustChange: v, cannotChange: v ? false : x.cannotChange, neverExpires: v ? false : x.neverExpires }))} />
          <CheckBox label="User cannot change password" checked={f.cannotChange} onChange={v => setF(x => ({ ...x, cannotChange: v, mustChange: v ? false : x.mustChange }))} />
          <CheckBox label="Password never expires" checked={f.neverExpires} onChange={v => setF(x => ({ ...x, neverExpires: v, mustChange: v ? false : x.mustChange }))} />
          <CheckBox label="Account is disabled" checked={f.disabled} disabled={self} onChange={put('disabled')} />
        </fieldset>
        <ExceptSwitch name={user.uid} url={`${url}/except`} on={data.groups.some(g => g.managed && g.except?.users.includes(user.uid))} act={act} />
        <fieldset>
          <legend>Account expires</legend>
          <label className="radio"><input type="radio" checked={f.expires === null} onChange={() => put('expires')(null)} />Never</label>
          <label className="radio"><input type="radio" checked={f.expires !== null} disabled={self} onChange={() => put('expires')(Math.floor(Date.now() / 1000) + 30 * 86400)} />End of
            <input type="date" disabled={f.expires === null} value={day(f.expires)} onChange={e => e.target.value && put('expires')(Date.parse(`${e.target.value}T23:59:59Z`) / 1000)} /></label>
        </fieldset>
        <ResetInline uid={user.uid} act={act} />
      </div>}
      {tab === 'Member Of' && <div className="stack">
        <ul className="members">
          {user.groups.filter(g => !data.groups.find(x => x.name === g)?.managed).map(g => (
            <li key={g}><span className="obj"><UsersRound size={16} /></span><span><strong>{g}</strong><small>{data.groups.find(x => x.name === g)?.label ?? data.groups.find(x => x.name === g)?.description}</small></span>
              {g !== 'everyone' && !(g === 'admins' && self) && !data.groups.find(x => x.name === g)?.except && <button className="btn small ghost" onClick={() => member(g, false)}>Remove</button>}</li>
          ))}
        </ul>
        {user.groups.some(g => data.groups.find(x => x.name === g)?.managed) && <p className="muted">Also in {user.groups.filter(g => data.groups.find(x => x.name === g)?.managed).length} “everyone except…” groups, which fill themselves.</p>}
        <div className="row">
          <select value={joining} onChange={e => setJoining(e.target.value)} aria-label="Group"><option value="">Add to a group…</option>{data.groups.filter(g => !user.groups.includes(g.name) && !g.except).map(g => <option key={g.name}>{g.name}</option>)}</select>
          <button className="btn" disabled={!joining} onClick={() => member(joining, true).then(() => setJoining(''))}><Plus size={16} />Add</button>
        </div>
      </div>}
      {tab === 'Object' && <dl className="kv">
        <dt>Distinguished name</dt><dd><code>{user.dn}</code></dd>
        <dt>User ID</dt><dd>{user.uidNumber}</dd>
        <dt>Created</dt><dd>{dateTime(user.created)}</dd>
        <dt>Last sign-in</dt><dd>{user.lastLogin ? dateTime(user.lastLogin) : 'Never'}</dd>
        <dt>Password last set</dt><dd>{dateTime(user.passwordSet)}</dd>
        <dt>Account expires</dt><dd>{user.expires ? date(user.expires) : 'Never'}</dd>
        <dt>Personal folder</dt><dd><a href={`/files/homes/${user.uid}`}>homes/{user.uid}</a></dd>
      </dl>}
      {tab === 'Attributes' && <AttributeEditor dn={user.dn} />}
    </Dialog>
  );
}

function AttributeEditor({ dn }: { dn: string }) {
  const { data, error } = useLoad(() => api<Attributes>('GET', '/admin/entry', undefined, { dn }), [dn]);
  if (!data) return <Loading error={error} />;
  return (
    <div className="attrs">
      <table><thead><tr><th>Attribute</th><th>Value</th></tr></thead>
        <tbody>{data.attributes.map(a => <tr key={a.name}><td>{a.name}</td><td>{a.values.map((v, i) => <div key={i}><code>{v}</code></div>)}</td></tr>)}</tbody>
      </table>
    </div>
  );
}

function ResetInline({ uid, act }: { uid: string; act: Act }) {
  const [pw, setPw] = useState('');
  return (
    <div className="row">
      <Field label="Set a new password"><input type="password" autoComplete="new-password" value={pw} onChange={e => setPw(e.target.value)} /></Field>
      <button className="btn" disabled={!pw} onClick={() => act(() => api('POST', `/admin/users/${encodeURIComponent(uid)}/password`, { password: pw, mustChange: false }), 'Password changed').then(ok => ok && setPw(''))}>Set password</button>
    </div>
  );
}

function ResetPassword({ uid, onClose, act }: { uid: string; onClose: () => void; act: Act }) {
  const me = useMe();
  const [pw, setPw] = useState('');
  const [again, setAgain] = useState('');
  const [must, setMust] = useState(true);
  return (
    <Dialog title="Reset password" subtitle={uid} icon={<KeyRound size={20} />} onClose={onClose} width={440}
      footer={buttons(onClose, <button className="btn primary" disabled={pw.length < me.minLength || pw !== again} onClick={() => act(() => api('POST', `/admin/users/${encodeURIComponent(uid)}/password`, { password: pw, mustChange: must }), 'Password changed').then(ok => ok && onClose())}>Reset password</button>)}>
      <div className="stack">
        <Field label="New password" hint={`At least ${me.minLength} characters.`}><input type="password" autoFocus autoComplete="new-password" value={pw} onChange={e => setPw(e.target.value)} /></Field>
        <Field label="Confirm password"><input type="password" autoComplete="new-password" value={again} onChange={e => setAgain(e.target.value)} /></Field>
        <CheckBox label="User must change password at next sign-in" checked={must} onChange={setMust} />
      </div>
    </Dialog>
  );
}

function NewUser({ ou, ous, onClose, act }: { ou: string; ous: Ou[]; onClose: () => void; act: Act }) {
  const me = useMe();
  const [f, setF] = useState({ first: '', last: '', uid: '', mail: '', password: '', again: '', ou, mustChange: true, admin: false });
  const [touched, setTouched] = useState(false);
  const put = (k: keyof typeof f) => (v: string | boolean) => setF(x => ({ ...x, [k]: v }));
  const name = `${f.first} ${f.last}`.trim();
  const uid = touched ? f.uid : f.first.toLowerCase().normalize('NFD').replace(/[^a-z0-9]/g, '');
  const ok = name && uid && f.password.length >= me.minLength && f.password === f.again;
  const input = (k: 'first' | 'last' | 'mail' | 'password' | 'again', type = 'text') => <input type={type} value={f[k]} autoComplete={type === 'password' ? 'new-password' : 'off'} onChange={e => put(k)(e.target.value)} />;
  return (
    <Dialog title="New user" icon={<UserIcon size={20} />} onClose={onClose}
      footer={buttons(onClose, <button className="btn primary" disabled={!ok} onClick={() => act(() => api('POST', '/admin/users', { uid, name, password: f.password, ou: f.ou, mail: f.mail, mustChange: f.mustChange, admin: f.admin }), `${name} created`).then(done => done && onClose())}>Create user</button>)}>
      <div className="grid2">
        <Field label="First name">{input('first')}</Field>
        <Field label="Last name">{input('last')}</Field>
        <Field label="User logon name" hint="Lower-case letters and numbers."><input value={uid} onChange={e => { setTouched(true); put('uid')(e.target.value.toLowerCase()); }} /></Field>
        <Field label="E-mail (optional)">{input('mail', 'email')}</Field>
        <Field label="Password" hint={`At least ${me.minLength} characters.`}>{input('password', 'password')}</Field>
        <Field label="Confirm password">{input('again', 'password')}</Field>
        <div className="span2"><Field label="Create in"><OuSelect ous={ous} value={f.ou} onChange={put('ou')} /></Field></div>
        <div className="span2 stack">
          <CheckBox label="User must change password at next sign-in" checked={f.mustChange} onChange={put('mustChange')} />
          <CheckBox label="Make this person a system administrator" checked={f.admin} onChange={put('admin')} />
        </div>
      </div>
    </Dialog>
  );
}

/** Whether the server keeps an "everyone except" group for this user or group. Applies at once. */
function ExceptSwitch({ name, url, on, act }: { name: string; url: string; on: boolean; act: Act }) {
  return (
    <fieldset>
      <legend>Automatic group</legend>
      <CheckBox label={`Keep an “everyone except ${name}” group`} checked={on} onChange={v => act(() => api('PUT', url, { on: v }), v ? 'Group created' : 'Group removed')} />
      <p className="muted">Holds everyone else. Removing it also removes the access given to it.</p>
    </fieldset>
  );
}

function NewGroup({ data, onClose, act }: { data: DirectoryData; onClose: () => void; act: Act }) {
  const [auto, setAuto] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [folder, setFolder] = useState(true);
  const [except, setExcept] = useState(NOBODY);
  const ready = auto ? chosen(except) : !!name;
  const create = () => act(() => api('POST', '/admin/groups', auto ? { name: '', except } : { name, description, folder }), 'Group created').then(ok => ok && onClose());
  return (
    <Dialog title="New group" icon={<UsersRound size={20} />} onClose={onClose} width={440}
      footer={buttons(onClose, <button className="btn primary" disabled={!ready} onClick={create}>Create group</button>)}>
      <div className="stack">
        <Field label="Kind">
          <select value={auto ? 'auto' : 'normal'} onChange={e => setAuto(e.target.value === 'auto')}>
            <option value="normal">Group with members I choose</option>
            <option value="auto">Everyone or some groups, except…</option>
          </select>
        </Field>
        {auto ? <>
          <p className="muted">The group fills itself, now and later: everyone, or the members of the groups you choose, apart from those you leave out.</p>
          <ExceptPicker people={data.users} groups={data.groups.filter(g => g.name !== 'everyone' && !g.except).map(g => g.name)} value={except} onChange={setExcept} />
        </> : <>
          <Field label="Group name"><input autoFocus value={name} onChange={e => setName(e.target.value.toLowerCase())} /></Field>
          <Field label="Description"><input value={description} onChange={e => setDescription(e.target.value)} /></Field>
          <CheckBox label="Create a shared folder for this group" checked={folder} onChange={setFolder} />
        </>}
      </div>
    </Dialog>
  );
}

function GroupProperties({ group, users, hasExcept, onClose, act }: { group: Group; users: User[]; hasExcept: boolean; onClose: () => void; act: Act }) {
  const me = useMe();
  const [tab, setTab] = useState('Members');
  const [description, setDescription] = useState(group.description);
  const [adding, setAdding] = useState('');
  const url = `/admin/groups/${encodeURIComponent(group.name)}`;
  const member = (uid: string, add: boolean) => act(() => api('PUT', `${url}/members`, { [add ? 'add' : 'remove']: [uid] }), add ? 'Member added' : 'Member removed');
  return (
    <Dialog title={`${group.name} Properties`} subtitle={group.label ?? 'Security group'} icon={<UsersRound size={20} />} onClose={onClose}
      footer={buttons(onClose, <button className="btn primary" disabled={description === group.description} onClick={() => act(() => api('PATCH', url, { description }), 'Saved').then(ok => ok && onClose())}>Apply</button>)}>
      <Tabs tabs={['General', 'Members']} value={tab} onChange={setTab} />
      {tab === 'General' ? <div className="stack">
        <Field label="Group name"><input value={group.name} readOnly /></Field>
        <Field label="Description"><input value={description} onChange={e => setDescription(e.target.value)} /></Field>
        {group.name !== 'everyone' && !group.except && <ExceptSwitch name={group.name} url={`${url}/except`} on={hasExcept} act={act} />}
        {group.hasFolder && <p><a href={`/files/groups/${group.name}`}>Open the group folder</a></p>}
      </div> : <div className="stack">
        <ul className="members">
          {group.members.map(uid => {
            const u = users.find(x => x.uid === uid);
            return <li key={uid}><Avatar name={u?.name ?? uid} size={30} /><span><strong>{u?.name ?? uid}</strong><small>{uid}</small></span>
              {group.name !== 'everyone' && !group.except && !(group.name === 'admins' && uid === me.uid) && <button className="btn small ghost" onClick={() => member(uid, false)}>Remove</button>}</li>;
          })}
          {group.members.length === 0 && <li className="muted">No members yet.</li>}
        </ul>
        {group.except ? <p className="muted">{group.label}. The list follows accounts and groups by itself.</p> : <div className="row">
          <select value={adding} onChange={e => setAdding(e.target.value)} aria-label="Member"><option value="">Add a member…</option>{users.filter(u => !group.members.includes(u.uid)).map(u => <option key={u.uid} value={u.uid}>{u.name}</option>)}</select>
          <button className="btn" disabled={!adding} onClick={() => member(adding, true).then(() => setAdding(''))}><Plus size={16} />Add</button>
        </div>}
      </div>}
    </Dialog>
  );
}

function NewOu({ parent, ous, onClose, act }: { parent: string; ous: Ou[]; onClose: () => void; act: Act }) {
  const [name, setName] = useState('');
  const [at, setAt] = useState(parent);
  return (
    <Dialog title="New organisational unit" icon={<Building2 size={20} />} onClose={onClose} width={440}
      footer={buttons(onClose, <button className="btn primary" disabled={!name.trim()} onClick={() => act(() => api('POST', '/admin/ous', { name: name.trim(), parent: at }), 'Unit created').then(ok => ok && onClose())}>Create unit</button>)}>
      <div className="stack"><Field label="Name"><input autoFocus value={name} onChange={e => setName(e.target.value)} /></Field><Field label="Inside"><OuSelect ous={ous} value={at} onChange={setAt} /></Field></div>
    </Dialog>
  );
}

function OuProperties({ ou, onClose, act }: { ou: Ou; onClose: () => void; act: Act }) {
  const [description, setDescription] = useState(ou.description);
  return (
    <Dialog title={`${ou.name} Properties`} subtitle="Organisational unit" icon={<Building2 size={20} />} onClose={onClose} width={480}
      footer={buttons(onClose, <button className="btn primary" disabled={description === ou.description} onClick={() => act(() => api('PATCH', '/admin/ous', { dn: ou.dn, description }), 'Saved').then(ok => ok && onClose())}>Apply</button>)}>
      <div className="stack"><Field label="Description"><input value={description} onChange={e => setDescription(e.target.value)} /></Field><dl className="kv"><dt>Distinguished name</dt><dd><code>{ou.dn}</code></dd></dl></div>
    </Dialog>
  );
}

function Move({ user, ous, onClose, act }: { user: User; ous: Ou[]; onClose: () => void; act: Act }) {
  const [ou, setOu] = useState(user.ou);
  return (
    <Dialog title={`Move ${user.name}`} icon={<FolderInput size={20} />} onClose={onClose} width={440}
      footer={buttons(onClose, <button className="btn primary" disabled={ou === user.ou} onClick={() => act(() => api('PATCH', `/admin/users/${encodeURIComponent(user.uid)}`, { ou }), 'Moved').then(ok => ok && onClose())}>Move</button>)}>
      <Field label="Move to"><OuSelect ous={ous} value={ou} onChange={setOu} /></Field>
    </Dialog>
  );
}

type Imported = { created: { uid: string; password: string }[]; failed: { uid: string; reason: string }[] };

function Import({ ous, ou, onClose, onDone }: { ous: Ou[]; ou: string; onClose: () => void; onDone: () => void }) {
  const [rows, setRows] = useState('');
  const [at, setAt] = useState(ou);
  const [must, setMust] = useState(true);
  const [result, setResult] = useState<Imported>();
  const run = useAction();
  return (
    <Dialog title="Import users" icon={<Upload size={20} />} onClose={onClose}
      footer={result ? <button className="btn primary" onClick={onClose}>Done</button> : buttons(onClose, <button className="btn primary" disabled={!rows.trim()} onClick={() => run(async () => { setResult(await api<Imported>('POST', '/admin/import', { rows, ou: at, mustChange: must })); onDone(); })}>Import</button>)}>
      {result ? <div className="stack">
        <p><b>{result.created.length}</b> users created. Generated passwords are shown only now.</p>
        {result.created.length > 0 && <table><tbody>{result.created.map(c => <tr key={c.uid}><td>{c.uid}</td><td><code>{c.password || '(as given)'}</code></td></tr>)}</tbody></table>}
        {result.failed.map(x => <div key={x.uid} className="alert">{x.uid}: {x.reason}</div>)}
      </div> : <div className="stack">
        <Field label="One user per line" hint="logon name, full name, e-mail, password. The last two are optional."><textarea rows={7} value={rows} onChange={e => setRows(e.target.value)} placeholder={'alice, Alice Example, alice@example.org\nbob, Bob Example'} /></Field>
        <Field label="Create in"><OuSelect ous={ous} value={at} onChange={setAt} /></Field>
        <CheckBox label="Users must change password at first sign-in" checked={must} onChange={setMust} />
      </div>}
    </Dialog>
  );
}
