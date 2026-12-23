import { useState } from 'react';
import { Unplug } from 'lucide-react';
import { api } from '../api';
import type { Sessions as Data } from '../types';
import { Loading, Tabs, useAction, useLoad } from '../ui';
import { dateTime } from '../format';

export function Sessions() {
  const { data, error, reload } = useLoad(() => api<Data>('GET', '/admin/sessions'), []);
  const [tab, setTab] = useState('Network drives');
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;
  const end = (action: string, id: string) => run(() => api('POST', '/admin/sessions', { action, id }), 'Session ended').then(reload);
  const nothing = (n: number, text: string) => <tr><td className="muted" colSpan={n}>{text}</td></tr>;
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Sessions</h1></div><button className="btn" onClick={reload}>Refresh</button></header>
      <div className="gap"><Tabs tabs={['Network drives', 'Open files', 'Web']} value={tab} onChange={setTab} /></div>
      <div className="card">
        {tab === 'Network drives' && <table>
          <thead><tr><th>User</th><th>Computer</th><th>Protocol</th><th>Encryption</th><th>Shares</th><th aria-label="Actions" /></tr></thead>
          <tbody>{data.smb.length === 0 ? nothing(6, 'Nobody is connected.') : data.smb.map((s, i) => (
            <tr key={i}><td>{s.user}</td><td>{s.client}</td><td className="muted">{s.dialect}</td><td className="muted">{s.encryption}</td><td className="muted">{s.shares.join(', ')}</td>
              <td className="act"><button className="btn small danger-text" onClick={() => end('kick-smb', s.user)}><Unplug size={14} />Disconnect</button></td></tr>
          ))}</tbody>
        </table>}
        {tab === 'Open files' && <table>
          <thead><tr><th>Folder</th><th>File</th></tr></thead>
          <tbody>{data.files.length === 0 ? nothing(2, 'No files are open over the network.') : data.files.map((f, i) => <tr key={i}><td className="muted">{f.folder}</td><td>{f.name}</td></tr>)}</tbody>
        </table>}
        {tab === 'Web' && <table>
          <thead><tr><th>User</th><th>Address</th><th>Signed in</th><th>Last active</th><th aria-label="Actions" /></tr></thead>
          <tbody>{data.web.map(s => (
            <tr key={s.id}><td>{s.uid}</td><td>{s.ip}</td><td className="muted">{dateTime(s.started)}</td><td className="muted">{dateTime(s.seen)}</td>
              <td className="act"><button className="btn small danger-text" onClick={() => end('revoke', s.id)}><Unplug size={14} />Sign out</button></td></tr>
          ))}</tbody>
        </table>}
      </div>
    </div>
  );
}
