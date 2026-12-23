import { useState } from 'react';
import { AlertTriangle, Download, Info, ScrollText } from 'lucide-react';
import { api, link } from '../api';
import type { Event, Events as Data } from '../types';
import { Dialog, Empty, Field, Loading, useLoad } from '../ui';

const when = (ts: string) => new Date(ts).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const NONE = { source: '', actor: '', action: '', q: '', result: '', from: '', to: '' };

export function Events() {
  const [filter, setFilter] = useState(NONE);
  const [draft, setDraft] = useState(NONE);
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<Event>();
  const { data, error, reload } = useLoad(() => api<Data>('GET', '/admin/events', undefined, { ...filter, page }), [filter, page]);
  const apply = () => { setFilter(draft); setPage(1); reload(); };
  const input = (k: keyof typeof NONE, label: string, type = 'text') =>
    <Field label={label}><input type={type} value={draft[k]} onChange={e => setDraft({ ...draft, [k]: e.target.value })} /></Field>;
  const select = (k: keyof typeof NONE, label: string, options: [string, string][]) =>
    <Field label={label}><select value={draft[k]} onChange={e => setDraft({ ...draft, [k]: e.target.value })}>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>;
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Event viewer</h1></div>
        <button className="btn" onClick={() => location.assign(link('/admin/events.csv', filter))}><Download size={16} />Export CSV</button>
      </header>
      <form className="card pad filters gap" onSubmit={e => { e.preventDefault(); apply(); }}>
        {select('source', 'Log', [['', 'All logs'], ['web', 'Security and administration'], ['smb', 'File access']])}
        {select('result', 'Level', [['', 'All levels'], ['failed', 'Failures only']])}
        {input('actor', 'User')}
        {input('action', 'Event')}
        {input('q', 'Contains')}
        {input('from', 'From', 'date')}
        {input('to', 'To', 'date')}
        <button className="btn primary">Filter</button>
        <button type="button" className="btn ghost" onClick={() => { setDraft(NONE); setFilter(NONE); setPage(1); }}>Clear</button>
      </form>
      <div className="card">
        {!data ? <Loading error={error} /> : data.events.length === 0 ? <Empty icon={<ScrollText size={34} />} title="No events match" /> : (
          <table className="events">
            <thead><tr><th>Level</th><th>Date and time</th><th>Event</th><th>User</th><th>Details</th></tr></thead>
            <tbody>{data.events.map((e, i) => (
              <tr key={i} tabIndex={0} onClick={() => setOpen(e)} onKeyDown={k => k.key === 'Enter' && setOpen(e)}>
                <td>{e.ok ? <span className="pill"><Info size={13} />Information</span> : <span className="pill bad"><AlertTriangle size={13} />Failure</span>}</td>
                <td className="muted nowrap">{when(e.ts)}</td>
                <td className="nowrap">{e.action}</td>
                <td>{e.actor}</td>
                <td className="muted clip">{e.detail}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
      {data && <footer className="status">
        <span>{data.total} events</span>
        <span className="pager">
          <button className="btn small" disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>Newer</button>
          Page {data.page} of {data.pages}
          <button className="btn small" disabled={data.page >= data.pages} onClick={() => setPage(data.page + 1)}>Older</button>
        </span>
      </footer>}
      {open && <Dialog title="Event properties" subtitle={open.action} icon={open.ok ? <Info size={20} /> : <AlertTriangle size={20} />} onClose={() => setOpen(undefined)}
        footer={<button className="btn primary" onClick={() => setOpen(undefined)}>Close</button>}>
        <dl className="kv">
          <dt>Log</dt><dd>{open.source === 'smb' ? 'File access' : 'Security and administration'}</dd>
          <dt>Level</dt><dd>{open.ok ? 'Information' : 'Failure'}</dd>
          <dt>Time</dt><dd>{when(open.ts)} ({open.ts})</dd>
          <dt>User</dt><dd>{open.actor}</dd>
          <dt>From address</dt><dd>{open.ip || '—'}</dd>
          <dt>Details</dt><dd><code>{open.detail || '—'}</code></dd>
        </dl>
      </Dialog>}
    </div>
  );
}
