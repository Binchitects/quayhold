import { useEffect, useRef, useState } from 'react';

export type Line = { name: string; values: number[] };

/** A round axis maximum at or above the data. */
function ceiling(max: number, binary: boolean) {
  if (max <= 0) return binary ? 1024 : 1;
  const unit = binary ? 1024 ** Math.floor(Math.log(Math.max(max, 1)) / Math.log(1024)) : 10 ** Math.floor(Math.log10(max));
  const steps = binary ? [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048] : [1, 2, 4, 5, 10];
  return (steps.find(s => s * unit >= max) ?? max / unit) * unit;
}

const clock = (t: number, long: boolean) => new Date(t * 1000).toLocaleString(undefined,
  long ? { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });

/** One or two measures with the same unit over time, with a crosshair readout and a table view. */
export function Chart({ title, note, times, lines, format, max, binary, days }: {
  title: string; note?: string; times: number[]; lines: Line[]; format: (v: number) => string; max?: number; binary?: boolean; days?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(480);
  const [at, setAt] = useState<number>();
  const [table, setTable] = useState(false);
  useEffect(() => {
    const o = new ResizeObserver(([e]) => setWidth(Math.max(220, e.contentRect.width)));
    o.observe(box.current!);
    return () => o.disconnect();
  }, []);

  const H = 168, left = 64, right = 8, top = 8, bottom = 22;
  const top_ = max ?? ceiling(Math.max(0, ...lines.flatMap(l => l.values)), !!binary);
  const [t0, t1] = [times[0] ?? 0, times[times.length - 1] ?? 1];
  const x = (t: number) => left + ((t - t0) / Math.max(1, t1 - t0)) * (width - left - right);
  const y = (v: number) => top + (1 - Math.min(v, top_) / top_) * (H - top - bottom);
  // A stretch with no samples (the server was off) is a gap, not a straight line.
  const step = times.length > 1 ? (t1 - t0) / (times.length - 1) : 0;
  const path = (values: number[]) => values.map((v, i) =>
    `${i === 0 || times[i] - times[i - 1] > Math.max(30, step * 4) ? 'M' : 'L'}${x(times[i]).toFixed(1)},${y(v).toFixed(1)}`).join('');
  const i = at ?? times.length - 1;

  return (
    <section className="card chart">
      <header>
        <div><h2>{title}</h2>{note && <small>{note}</small>}</div>
        <button className="btn ghost small" aria-pressed={table} onClick={() => setTable(!table)}>{table ? 'Chart' : 'Table'}</button>
      </header>
      <ul className="legend">{lines.map((l, k) => (
        <li key={l.name}>{lines.length > 1 && <i className={`key s${k + 1}`} />}<span>{l.name}</span><b>{l.values.length ? format(l.values[i]) : '—'}</b></li>
      ))}<li className="when">{times.length ? (at === undefined ? 'now' : clock(times[i], !!days)) : ''}</li></ul>
      <div ref={box}>
        {table ? (
          <div className="chart-table"><table>
            <thead><tr><th>Time</th>{lines.map(l => <th key={l.name} className="num">{l.name}</th>)}</tr></thead>
            <tbody>{times.map((t, k) => <tr key={t}><td>{clock(t, !!days)}</td>{lines.map(l => <td key={l.name} className="num">{format(l.values[k])}</td>)}</tr>).reverse()}</tbody>
          </table></div>
        ) : times.length < 2 ? <p className="muted chart-empty">Collecting data. The first points appear after about half a minute.</p> : (
          <svg width={width} height={H} role="img" aria-label={`${title}: ${lines.map(l => `${l.name} ${format(l.values[l.values.length - 1])}`).join(', ')}`}
            onPointerLeave={() => setAt(undefined)}
            onPointerMove={e => {
              const t = t0 + ((e.clientX - e.currentTarget.getBoundingClientRect().left - left) / (width - left - right)) * (t1 - t0);
              let best = 0;
              times.forEach((v, k) => { if (Math.abs(v - t) < Math.abs(times[best] - t)) best = k; });
              setAt(best);
            }}>
            {[0, 0.5, 1].map(f => <g key={f}>
              <line className="grid" x1={left} x2={width - right} y1={y(top_ * f)} y2={y(top_ * f)} />
              <text x={left - 8} y={y(top_ * f) + 4} textAnchor="end">{format(top_ * f)}</text>
            </g>)}
            <text x={left} y={H - 5}>{clock(t0, !!days)}</text>
            <text x={width - right} y={H - 5} textAnchor="end">{clock(t1, !!days)}</text>
            {lines.length === 1 && <path className="wash s1" d={`${path(lines[0].values)}L${x(t1)},${y(0)}L${x(t0)},${y(0)}Z`} />}
            {lines.map((l, k) => <path key={l.name} className={`line s${k + 1}`} d={path(l.values)} />)}
            {at !== undefined && <>
              <line className="cross" x1={x(times[i])} x2={x(times[i])} y1={top} y2={H - bottom} />
              {lines.map((l, k) => <circle key={l.name} className={`dot s${k + 1}`} cx={x(times[i])} cy={y(l.values[i])} r={4} />)}
            </>}
          </svg>
        )}
      </div>
    </section>
  );
}
