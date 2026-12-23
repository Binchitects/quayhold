import { useEffect, useState } from 'react';
import { api } from '../api';
import { navigate } from '../router';
import { Chart } from '../chart';
import type { Metrics, Sample } from '../types';
import { Loading, useLoad } from '../ui';
import { bytes, dateTime } from '../format';

const RANGES: [string, string][] = [['1h', 'Last hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];
const percent = (v: number) => `${Math.round(v)}%`;
const rate = (v: number) => `${bytes(Math.round(v))}/s`;
const count = (v: number) => (v === 0 ? '0' : v < 10 ? v.toFixed(1) : String(Math.round(v)));

export function Monitor() {
  const [range, setRange] = useState('1h');
  const { data, error, reload } = useLoad(() => api<Metrics>('GET', '/admin/metrics', undefined, { range }), [range]);
  useEffect(() => {
    const id = setInterval(() => { if (!document.hidden) reload(); }, 10_000);
    return () => clearInterval(id);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const s = data?.series ?? [];
  const times = s.map(p => p.t);
  const col = (k: keyof Sample) => s.map(p => p[k]);
  const days = range !== '1h';
  const now = s[s.length - 1];

  return (
    <div className="page">
      <header className="page-head">
        <div><div className="crumbs"><span>Administration</span></div><h1>Performance</h1></div>
        <div className="seg" role="group" aria-label="Time range">{RANGES.map(([v, l]) => <button key={v} aria-pressed={v === range} onClick={() => setRange(v)}>{l}</button>)}</div>
      </header>
      {!data ? <div className="card gap"><Loading error={error} /></div> : <>
        <div className="stats">
          <div className="card stat"><small>Processor</small><strong>{now ? percent(now.cpu) : '—'}</strong><span className="muted">{data.cpus} cores · load {now ? now.load.toFixed(2) : '—'}</span></div>
          <div className="card stat"><small>Memory</small><strong>{percent((data.memory.used / data.memory.total) * 100)}</strong><span className="muted">{bytes(data.memory.used)} of {bytes(data.memory.total)}</span></div>
          <div className="card stat"><small>Disk space</small><strong>{percent((data.disk.used / data.disk.total) * 100)}</strong><span className="muted">{bytes(data.disk.used)} of {bytes(data.disk.total)}</span></div>
          <div className="card stat"><small>Connected now</small><strong>{now ? now.smb_sessions : '—'}</strong><span className="muted">network drives · {now ? now.web_sessions : 0} on the web</span></div>
        </div>

        <h3 className="section">Server <span>the whole machine, including anything else running on it</span></h3>
        <div className="charts">
          <Chart title="Processor" times={times} days={days} max={100} format={percent} lines={[{ name: 'In use', values: col('cpu') }]} />
          <Chart title="Memory" times={times} days={days} max={100} format={percent} lines={[{ name: 'In use', values: col('memory') }]} />
          <Chart title="Disk throughput" note="Drive that holds the files" times={times} days={days} binary format={rate} lines={[{ name: 'Read', values: col('disk_read') }, { name: 'Write', values: col('disk_write') }]} />
          <Chart title="Disk operations" note="Per second" times={times} days={days} format={count} lines={[{ name: 'Operations', values: col('disk_iops') }]} />
          <Chart title="Disk busy" times={times} days={days} max={100} format={percent} lines={[{ name: 'Busy', values: col('disk_busy') }]} />
          <Chart title="Space used" times={times} days={days} binary max={data.disk.total} format={v => bytes(Math.round(v))} lines={[{ name: 'Used', values: col('disk_used') }]} />
        </div>

        <h3 className="section">Network traffic <span>in is towards the server</span></h3>
        <div className="charts">
          <Chart title="Network drives" note="File server container" times={times} days={days} binary format={rate} lines={[{ name: 'In', values: col('smb_in') }, { name: 'Out', values: col('smb_out') }]} />
          <Chart title="Web" note="HTTPS entry point" times={times} days={days} binary format={rate} lines={[{ name: 'In', values: col('web_in') }, { name: 'Out', values: col('web_out') }]} />
          <Chart title="Web requests" note="Per second" times={times} days={days} format={count} lines={[{ name: 'Requests', values: col('web_requests') }]} />
        </div>

        <h3 className="section">DNS <span>totals since the DNS service started: {data.dns.queries ?? 0} queries, {data.dns.answered ?? 0} answered here, {data.dns.forwarded ?? 0} forwarded, {data.dns.nxdomain ?? 0} unknown, {data.dns.refused ?? 0} refused</span></h3>
        <div className="charts">
          <Chart title="Queries" note="Per second" times={times} days={days} format={count} lines={[{ name: 'Queries', values: col('dns_queries') }]} />
          <Chart title="DNS traffic" times={times} days={days} binary format={rate} lines={[{ name: 'In', values: col('dns_in') }, { name: 'Out', values: col('dns_out') }]} />
        </div>
        <div className="columns">
          {([['Most asked names', data.dns.top_names], ['Busiest clients', data.dns.top_clients]] as const).map(([title, list]) => (
            <section className="card pad" key={title}>
              <h2>{title}</h2>
              {!list?.length ? <p className="muted">No queries yet.</p> : <ul className="lines">{list.map(([name, n]) => <li key={name}><code>{name}</code><b>{n}</b></li>)}</ul>}
            </section>
          ))}
        </div>

        <h3 className="section">Most used files <span>opened from network drives or downloaded on the web</span></h3>
        <div className="card">
          {data.files.length === 0 ? <p className="muted pad">Nothing has been opened yet.</p> : (
            <table>
              <thead><tr><th>File</th><th className="num">Network drives</th><th className="num">Web</th><th>Last used</th></tr></thead>
              <tbody>{data.files.map(f => {
                const folder = f.path.split('/').slice(0, -1);
                return (
                  <tr key={f.path}>
                    <td className="name"><div><span><a onClick={() => navigate(`/files/${folder.map(encodeURIComponent).join('/')}`)}>{f.path.split('/').pop()}</a><small>{folder.join('/')}</small></span></div></td>
                    <td className="num">{f.network}</td><td className="num">{f.web}</td><td className="muted">{dateTime(f.last)}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          )}
        </div>
      </>}
    </div>
  );
}
