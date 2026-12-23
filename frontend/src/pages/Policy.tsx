import { useState, type ReactNode } from 'react';
import { api } from '../api';
import type { Policy as Data } from '../types';
import { CheckBox, Loading, useAction, useLoad } from '../ui';

const SECTIONS = ['Password Policy', 'Account Lockout Policy', 'File Server', 'Audit Policy', 'Web Console'] as const;
type Key = keyof Data;

export function Policy() {
  const { data, error, reload } = useLoad(() => api<Data>('GET', '/admin/policy'), []);
  if (!data) return <div className="page"><Loading error={error} /></div>;
  return <Editor saved={data} reload={reload} />;
}

function Editor({ saved, reload }: { saved: Data; reload: () => void }) {
  const [f, setF] = useState(saved);
  const [section, setSection] = useState<(typeof SECTIONS)[number]>('Password Policy');
  const run = useAction();
  const changed = JSON.stringify(f) !== JSON.stringify(saved);
  const put = (k: Key, v: Data[Key]) => setF(x => ({ ...x, [k]: v }));

  const row = (name: string, about: string, control: ReactNode) => (
    <div className="setting" key={name}><div><strong>{name}</strong><small>{about}</small></div><div>{control}</div></div>
  );
  const num = (k: Key, name: string, about: string, unit: string, min: number, max: number) => row(name, about,
    <span className="unit"><input type="number" aria-label={name} min={min} max={max} value={f[k] as number} onChange={e => put(k, Number(e.target.value))} />{unit}</span>);
  const flag = (k: Key, name: string, about: string) => row(name, about, <CheckBox label={f[k] ? 'Enabled' : 'Disabled'} checked={f[k] as boolean} onChange={v => put(k, v)} />);
  const pick = (k: Key, name: string, about: string, options: [string, string][]) => row(name, about,
    <select aria-label={name} value={f[k] as string} onChange={e => put(k, e.target.value)}>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>);

  const body: Record<(typeof SECTIONS)[number], ReactNode> = {
    'Password Policy': [
      num('history', 'Enforce password history', 'Passwords a user cannot use again. 0 turns it off.', 'passwords', 0, 24),
      num('max_age_days', 'Maximum password age', 'After this, the password must be changed. 0 means never.', 'days', 0, 3650),
      num('min_age_days', 'Minimum password age', 'How long before a user may change it again.', 'days', 0, 998),
      num('min_length', 'Minimum password length', 'Applies to new and changed passwords.', 'characters', 6, 64),
      flag('complexity', 'Password must meet complexity requirements', 'Three of: lower case, upper case, digits, symbols; not the user name.'),
    ],
    'Account Lockout Policy': [
      num('lockout_threshold', 'Account lockout threshold', 'Failed sign-ins before the account locks. 0 turns lockout off.', 'attempts', 0, 100),
      num('lockout_minutes', 'Account lockout duration', '0 keeps it locked until an administrator unlocks it.', 'minutes', 0, 10080),
      num('lockout_window', 'Reset lockout counter after', 'Failed attempts older than this are forgotten.', 'minutes', 1, 10080),
    ],
    'File Server': [
      pick('smb_min_protocol', 'Oldest SMB version allowed', 'SMB 1 and 2 are never offered.', [['SMB3_00', 'SMB 3.0'], ['SMB3_02', 'SMB 3.0.2'], ['SMB3_11', 'SMB 3.1.1 only']]),
      pick('smb_encrypt', 'Encryption', 'Required refuses unencrypted connections.', [['required', 'Required'], ['desired', 'When the client supports it']]),
      row('Allowed computers', 'Addresses or ranges that may connect. Empty allows any.', <input aria-label="Allowed computers" value={f.smb_hosts_allow} placeholder="192.168.1.0/24" onChange={e => put('smb_hosts_allow', e.target.value)} />),
      num('smb_idle_minutes', 'Disconnect idle sessions after', '0 means never.', 'minutes', 0, 10080),
      flag('smb_admin_share', 'Administrative share (files$)', 'A hidden network drive with every folder, for system administrators only.'),
      num('reconcile_minutes', 'Re-check folder permissions every', '0 checks only after changes and on demand.', 'minutes', 0, 10080),
    ],
    'Audit Policy': [
      pick('smb_audit', 'File access auditing', 'What is recorded for network drive activity. Failures are always recorded.', [['basic', 'Basic: connect, create, rename, delete'], ['detailed', 'Detailed: also permission and size changes']]),
      num('audit_days', 'Keep events for', 'Older events are removed.', 'days', 1, 3650),
    ],
    'Web Console': [
      num('session_hours', 'Sign-in lasts', 'Applies to new sign-ins.', 'hours', 1, 168),
      pick('two_factor', 'Two-step sign-in', 'Who must enter a code from their phone when signing in to the web. Anyone may turn it on.', [['optional', 'Optional'], ['admins', 'Required for administrators'], ['everyone', 'Required for everyone']]),
    ],
  };

  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Security policy</h1></div></header>
      <div className="split gap">
        <nav className="card tree">{SECTIONS.map(s => <button key={s} className={s === section ? 'on' : ''} onClick={() => setSection(s)}>{s}</button>)}</nav>
        <div>
          <section className="card">{body[section]}</section>
          <div className="toolbar end">
            <span className="muted">{changed ? 'You have unsaved changes.' : ''}</span>
            <button className="btn" disabled={!changed} onClick={() => setF(saved)}>Discard</button>
            <button className="btn primary" disabled={!changed} onClick={() => run(() => api('PUT', '/admin/policy', f), 'Policy saved').then(ok => ok && reload())}>Apply</button>
          </div>
        </div>
      </div>
    </div>
  );
}
