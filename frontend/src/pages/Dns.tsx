import { useState } from 'react';
import { Globe, Plus, Server, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { DnsData, DnsRecord } from '../types';
import { Confirm, Dialog, Field, Loading, useAction, useLoad } from '../ui';

const HINT: Record<string, string> = {
  A: '192.168.1.20', AAAA: 'fd00::20', CNAME: 'server.example.com', MX: '10 mail.example.com',
  TXT: 'v=spf1 mx -all', SRV: '10 5 5060 sip.example.com', NS: 'ns.example.com', PTR: 'printer.example.com',
};
const OTHER = 'Other names';

const under = (name: string, zone: string) => name === zone || name.endsWith(`.${zone}`);
/** The most specific zone holding the name. */
const zoneOf = (name: string, zones: string[]) => zones.filter(z => under(name, z)).sort((a, b) => b.length - a.length)[0] ?? OTHER;

export function Dns() {
  const { data, error, reload } = useLoad(() => api<DnsData>('GET', '/admin/dns'), []);
  const [at, setAt] = useState('');
  const [adding, setAdding] = useState<'record' | 'zone'>();
  const [remove, setRemove] = useState<DnsRecord | string>();
  const [f, setF] = useState({ name: '', kind: 'A', value: '', ttl: '' });
  const [zoneName, setZoneName] = useState('');
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;

  const zones = [data.domain, ...(data.zones ?? [])];
  const groups = data.records.some(r => zoneOf(r.name, zones) === OTHER) ? [...zones, OTHER] : zones;
  const zone = groups.includes(at) ? at : data.domain;
  const records = data.records.filter(r => zoneOf(r.name, zones) === zone);
  const relative = (name: string) => (zone === OTHER ? name : name === zone ? '@' : name.slice(0, -zone.length - 1));
  const addRecord = () => run(() => api('POST', '/admin/dns', { zone, name: f.name, kind: f.kind, value: f.value, ttl: f.ttl ? Number(f.ttl) : null }), 'Record added')
    .then(ok => { if (ok) { setAdding(undefined); setF({ name: '', kind: 'A', value: '', ttl: '' }); reload(); } });
  const addZone = () => run(() => api('POST', '/admin/dns/zones', { name: zoneName }), 'Domain added')
    .then(ok => { if (ok) { setAt(zoneName.trim().toLowerCase().replace(/\.$/, '')); setAdding(undefined); setZoneName(''); reload(); } });

  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>DNS</h1></div></header>
      <div className="toolbar">
        <button className="btn primary" disabled={zone === OTHER} onClick={() => setAdding('record')}><Plus size={16} />New record</button>
        <button className="btn" onClick={() => setAdding('zone')}><Globe size={16} />New domain</button>
        <span className="grow" />
        {zone !== data.domain && zone !== OTHER && <button className="btn ghost" onClick={() => setRemove(zone)}><Trash2 size={16} />Delete domain</button>}
      </div>
      <div className="split">
        <nav className="card tree" aria-label="Domains">
          {groups.map(z => (
            <button key={z} className={z === zone ? 'on' : ''} aria-current={z === zone} onClick={() => setAt(z)}>
              {z === data.domain ? <Server size={16} /> : <Globe size={16} />}{z}<em>{data.records.filter(r => zoneOf(r.name, zones) === z).length}</em>
            </button>
          ))}
        </nav>
        <div>
          <div className="card">
            <table>
              <thead><tr><th>Name</th><th>Type</th><th>Data</th><th className="narrow-hide">TTL</th><th aria-label="Actions" /></tr></thead>
              <tbody>{records.map(r => (
                <tr key={`${r.name}|${r.kind}|${r.value}`}><td title={r.name}>{relative(r.name)}</td><td><span className="pill">{r.kind}</span></td><td><code>{r.value}</code></td>
                  <td className="muted narrow-hide">{r.ttl ?? 60} s</td>
                  <td className="act"><button className="icon-btn" aria-label={`Delete ${r.name} ${r.kind}`} onClick={() => setRemove(r)}><Trash2 size={16} /></button></td></tr>
              ))}
              {records.length === 0 && <tr><td colSpan={5} className="muted">No records yet.</td></tr>}</tbody>
            </table>
          </div>
          {zone === data.domain
            ? <p className="note"><span>This is the server's own domain. To change it, run <code>sudo qhctl config set DOMAIN=new.example.com</code> on the server.</span></p>
            : <p className="note">Computers see these records when they use this server for DNS. Names in no domain here are passed to the forwarder, if one is set.</p>}
        </div>
      </div>
      {adding === 'record' && <Dialog title="New record" subtitle={zone} onClose={() => setAdding(undefined)} width={440} footer={<>
        <button className="btn" onClick={() => setAdding(undefined)}>Cancel</button>
        <button className="btn primary" disabled={!f.value} onClick={addRecord}>Add record</button>
      </>}>
        <div className="stack">
          <Field label="Name" hint={`Empty or @ means ${zone} itself; * answers for every other name.`}><input autoFocus value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="www" /></Field>
          <Field label="Type"><select value={f.kind} onChange={e => setF({ ...f, kind: e.target.value })}>{Object.keys(HINT).map(k => <option key={k}>{k}</option>)}</select></Field>
          <Field label="Data"><input value={f.value} onChange={e => setF({ ...f, value: e.target.value })} placeholder={HINT[f.kind]} /></Field>
          <Field label="TTL in seconds" hint="How long computers remember the answer. Empty means 60."><input type="number" min="1" max="604800" value={f.ttl} onChange={e => setF({ ...f, ttl: e.target.value })} /></Field>
        </div>
      </Dialog>}
      {adding === 'zone' && <Dialog title="New domain" onClose={() => setAdding(undefined)} width={440} footer={<>
        <button className="btn" onClick={() => setAdding(undefined)}>Cancel</button>
        <button className="btn primary" disabled={!zoneName.trim()} onClick={addZone}>Add domain</button>
      </>}>
        <Field label="Domain name" hint="For example example.com, or 1.168.192.in-addr.arpa for reverse lookups."><input autoFocus value={zoneName} onChange={e => setZoneName(e.target.value)} onKeyDown={e => e.key === 'Enter' && zoneName.trim() && addZone()} placeholder="example.com" /></Field>
      </Dialog>}
      {typeof remove === 'object' && <Confirm danger title="Delete record?" action="Delete" onClose={() => setRemove(undefined)} message={<>{remove.name} {remove.kind} {remove.value}</>}
        onConfirm={() => run(() => api('DELETE', '/admin/dns', undefined, { name: remove.name, kind: remove.kind, value: remove.value }), 'Record deleted').then(reload)} />}
      {typeof remove === 'string' && <Confirm danger title="Delete domain?" action="Delete" onClose={() => setRemove(undefined)} message={<>Delete <b>{remove}</b> and all its records?</>}
        onConfirm={() => run(() => api('DELETE', `/admin/dns/zones/${encodeURIComponent(remove)}`), 'Domain deleted').then(reload)} />}
    </div>
  );
}
