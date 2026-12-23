import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, HardDrive, KeyRound, MemoryStick, ShieldCheck, Users } from 'lucide-react';
import { api } from '../api';
import { navigate } from '../router';
import type { Overview as Data } from '../types';
import { Loading, useLoad } from '../ui';
import { bytes, dateTime } from '../format';
import { StateBadge } from './Directory';

function Stat({ icon, label, value, note, meter }: { icon: ReactNode; label: string; value: string; note?: string; meter?: number }) {
  return (
    <div className="card stat">
      <span className="stat-icon">{icon}</span>
      <small>{label}</small>
      <strong>{value}</strong>
      {meter !== undefined && <div className={meter > 0.9 ? 'meter hot' : 'meter'}><i style={{ width: `${Math.min(100, meter * 100)}%` }} /></div>}
      {note && <span className="muted">{note}</span>}
    </div>
  );
}

export function Overview() {
  const { data, error } = useLoad(() => api<Data>('GET', '/admin/overview'), []);
  if (!data) return <div className="page"><Loading error={error} /></div>;
  const down = data.services.filter(s => !s.up);
  const max = Math.max(1, ...data.usage.map(u => u.bytes));
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Overview</h1></div>
        <p className="chips">{data.services.map(s => <span key={s.name} className={s.up ? 'pill good' : 'pill bad'}>{s.up ? <CheckCircle2 size={13} /> : <AlertTriangle size={13} />}{s.name}</span>)}</p>
      </header>
      {down.length > 0 && <div className="alert gap"><AlertTriangle size={17} />Not responding: {down.map(s => s.name).join(', ')}</div>}
      <div className="stats">
        <Stat icon={<HardDrive size={18} />} label="Storage used" value={bytes(data.disk.used)} meter={data.disk.used / data.disk.total} note={`of ${bytes(data.disk.total)}`} />
        <Stat icon={<MemoryStick size={18} />} label="Memory used" value={bytes(data.memory.used)} meter={data.memory.used / data.memory.total} note={`of ${bytes(data.memory.total)} · load ${data.load[0] ?? '—'}`} />
        <Stat icon={<Users size={18} />} label="Accounts" value={String(data.users)} note={`${data.groups} groups · ${data.sessions} signed in`} />
        <Stat icon={<KeyRound size={18} />} label="Failed sign-ins" value={String(data.failedLogins)} note="in the last 24 hours" />
        <Stat icon={<ShieldCheck size={18} />} label="Permissions" value={!data.health ? 'Pending' : data.health.error ? 'Problem' : data.health.fixed.length ? 'Corrected' : 'In sync'} note={data.health ? `checked ${dateTime(data.health.at)}` : 'not checked yet'} />
      </div>
      <div className="columns">
        <section className="card pad">
          <h2>Accounts needing attention</h2>
          {data.attention.length === 0 ? <p className="muted">All accounts are in good standing.</p> : (
            <ul className="lines">{data.attention.map(a => <li key={a.uid}><a onClick={() => navigate('/admin/directory')}>{a.name}</a><StateBadge state={a.state} /></li>)}</ul>
          )}
        </section>
        <section className="card pad">
          <h2>Largest personal folders</h2>
          <ul className="lines">{data.usage.map(u => (
            <li key={u.name}><a onClick={() => navigate(`/files/homes/${u.name}`)}>{u.name}</a><div className="meter"><i style={{ width: `${(u.bytes / max) * 100}%` }} /></div><span className="muted">{bytes(u.bytes)}</span></li>
          ))}</ul>
        </section>
        <section className="card pad">
          <h2>DNS since start</h2>
          <ul className="lines">{(['queries', 'answered', 'forwarded', 'nxdomain', 'refused'] as const).map(k => <li key={k}><span>{{ queries: 'Queries', answered: 'Answered here', forwarded: 'Forwarded', nxdomain: 'Unknown names', refused: 'Refused' }[k]}</span><b>{data.dns[k] ?? 0}</b></li>)}</ul>
        </section>
      </div>
    </div>
  );
}
