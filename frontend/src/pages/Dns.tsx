import { useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { DnsData } from '../types';
import { Confirm, Dialog, Field, Loading, useAction, useLoad } from '../ui';

const HINT: Record<string, string> = { A: '192.168.1.20', AAAA: 'fd00::20', CNAME: 'files.quayhold.home.arpa', TXT: 'any text', MX: '10 mail.quayhold.home.arpa', PTR: 'printer.quayhold.home.arpa' };

export function Dns() {
  const { data, error, reload } = useLoad(() => api<DnsData>('GET', '/admin/dns'), []);
  const [adding, setAdding] = useState(false);
  const [remove, setRemove] = useState<DnsData['records'][number]>();
  const [f, setF] = useState({ name: '', kind: 'A', value: '' });
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Forward lookup zone</span></div><h1>{data.domain}</h1></div></header>
      <div className="toolbar"><button className="btn primary" onClick={() => setAdding(true)}><Plus size={16} />New record</button></div>
      <div className="card">
        <table>
          <thead><tr><th>Name</th><th>Type</th><th>Data</th><th aria-label="Actions" /></tr></thead>
          <tbody>{data.records.map(r => (
            <tr key={`${r.name}|${r.kind}|${r.value}`}><td>{r.name}</td><td><span className="pill">{r.kind}</span></td><td><code>{r.value}</code></td>
              <td className="act"><button className="icon-btn" aria-label={`Delete ${r.name}`} onClick={() => setRemove(r)}><Trash2 size={16} /></button></td></tr>
          ))}</tbody>
        </table>
      </div>
      {adding && <Dialog title="New record" onClose={() => setAdding(false)} width={440} footer={<>
        <button className="btn" onClick={() => setAdding(false)}>Cancel</button>
        <button className="btn primary" disabled={!f.name || !f.value} onClick={() => run(() => api('POST', '/admin/dns', f), 'Record added').then(ok => { if (ok) { setAdding(false); setF({ name: '', kind: 'A', value: '' }); reload(); } })}>Add record</button>
      </>}>
        <div className="stack">
          <Field label="Name" hint={`A short name gets .${data.domain} added.`}><input autoFocus value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="printer" /></Field>
          <Field label="Type"><select value={f.kind} onChange={e => setF({ ...f, kind: e.target.value })}>{Object.keys(HINT).map(k => <option key={k}>{k}</option>)}</select></Field>
          <Field label="Data"><input value={f.value} onChange={e => setF({ ...f, value: e.target.value })} placeholder={HINT[f.kind]} /></Field>
        </div>
      </Dialog>}
      {remove && <Confirm danger title="Delete record?" action="Delete" onClose={() => setRemove(undefined)} message={<>{remove.name} {remove.kind} {remove.value}</>}
        onConfirm={() => run(() => api('DELETE', '/admin/dns', undefined, remove), 'Record deleted').then(reload)} />}
    </div>
  );
}
