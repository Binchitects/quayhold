import { useEffect, useState } from 'react';
import { api } from '../api';
import { navigate } from '../router';
import type { Limit, Storage as Data, StorageFolder } from '../types';
import { CheckBox, Dialog, Field, Loading, Tabs, useAction, useLoad } from '../ui';
import { bytes, dateTime } from '../format';

const GB = 1024 ** 3, MB = 1024 ** 2;
const UNITS: [string, number][] = [['MB', MB], ['GB', GB], ['TB', 1024 ** 4]];
const AREAS: [string, string][] = [['Personal folders', 'homes'], ['Group folders', 'groups'], ['Server shares', 'shares']];

/** A size with its unit; 0 means none. */
function Size({ label, hint, value, onChange }: { label: string; hint?: string; value: number; onChange: (bytes: number) => void }) {
  const [unit, setUnit] = useState(() => (value && value % GB !== 0 ? MB : GB));
  const [text, setText] = useState(() => (value ? String(+(value / unit).toFixed(2)) : ''));
  useEffect(() => { if (Math.round(Number(text) * unit) !== value) setText(value ? String(+(value / unit).toFixed(2)) : ''); }, [value]); // eslint-disable-line react-hooks/exhaustive-deps
  const emit = (t: string, u: number) => onChange(Math.max(0, Math.round((Number(t) || 0) * u)));
  return (
    <Field label={label} hint={hint}>
      <span className="size">
        <input type="number" min="0" step="any" placeholder="No limit" value={text} onChange={e => { setText(e.target.value); emit(e.target.value, unit); }} />
        <select aria-label={`${label} unit`} value={unit} onChange={e => { const u = Number(e.target.value); setUnit(u); emit(text, u); }}>
          {UNITS.map(([l, v]) => <option key={l} value={v}>{l}</option>)}
        </select>
      </span>
    </Field>
  );
}

function LimitFields({ value, onChange }: { value: Limit; onChange: (l: Limit) => void }) {
  return (
    <div className="grid2">
      <Size label="Limit" hint="Leave empty for no limit." value={value.limit} onChange={limit => onChange({ ...value, limit })} />
      <Size label="Warn at" hint="Recorded in the event viewer." value={value.warn} onChange={warn => onChange({ ...value, warn })} />
    </div>
  );
}

export function Usage({ used, limit, state }: { used: number; limit: number; state: string }) {
  return (
    <div className="usage">
      <span>{bytes(used)}{limit > 0 && <span className="muted"> of {bytes(limit)}</span>}</span>
      {limit > 0 && <div className={state === 'over' ? 'meter hot' : state === 'warning' ? 'meter warn' : 'meter'}><i style={{ width: `${Math.min(100, (used / limit) * 100)}%` }} /></div>}
    </div>
  );
}

export function Storage() {
  const { data, error, reload } = useLoad(() => api<Data>('GET', '/admin/storage'), []);
  const [tab, setTab] = useState(AREAS[0][0]);
  const [editing, setEditing] = useState<StorageFolder>();
  useEffect(() => {
    const id = setInterval(() => { if (!document.hidden) reload(); }, 10_000);
    return () => clearInterval(id);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (!data) return <div className="page"><Loading error={error} /></div>;
  const area = AREAS.find(a => a[0] === tab)![1];
  const rows = data.folders.filter(f => f.path.startsWith(`${area}/`)).sort((a, b) => b.used - a.used);
  return (
    <div className="page">
      <header className="page-head">
        <div><div className="crumbs"><span>Administration</span></div><h1>Storage limits</h1></div>
        <p className="muted">Measured {data.at ? dateTime(data.at) : 'not yet'}</p>
      </header>
      <Defaults saved={data} reload={reload} />
      <h3 className="section">Folders</h3>
      <Tabs tabs={AREAS.map(a => a[0])} value={tab} onChange={setTab} />
      <div className="card">
        {rows.length === 0 ? <p className="muted pad">There are no folders here yet.</p> : (
          <table>
            <thead><tr><th>Folder</th><th className="wide-col">Used</th><th className="num">Files</th><th>Status</th><th className="act" /></tr></thead>
            <tbody>{rows.map(f => (
              <tr key={f.path}>
                <td className="name"><div><span><a onClick={() => navigate(`/files/${f.path.split('/').map(encodeURIComponent).join('/')}`)}>{f.path.slice(area.length + 1)}</a><small>{f.own ? 'Own limit' : f.limit ? 'Default limit' : 'No limit'}</small></span></div></td>
                <td className="wide-col"><Usage {...f} /></td>
                <td className="num">{f.files}</td>
                <td><span className={f.state === 'over' ? 'pill bad' : f.state === 'warning' ? 'pill warn' : 'pill good'}>{f.state === 'over' ? 'Limit reached' : f.state === 'warning' ? 'Warning' : 'OK'}</span></td>
                <td className="act"><button className="btn small" onClick={() => setEditing(f)}>Set limit</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
      <p className="note">A limit counts every file in the folder, whoever put it there. Network drives show the limit as the size of the drive.</p>
      {editing && <FolderDialog folder={editing} onClose={() => setEditing(undefined)} onSaved={reload} />}
    </div>
  );
}

function Defaults({ saved, reload }: { saved: Data; reload: () => void }) {
  const pick = (d: Data) => ({ enforce: d.enforce, defaultUser: d.defaultUser, defaultGroup: d.defaultGroup, usersMayShare: d.usersMayShare, maxSharesPerUser: d.maxSharesPerUser, publicLinks: d.publicLinks, linkMaxDays: d.linkMaxDays });
  const [f, setF] = useState(() => pick(saved));
  const [base, setBase] = useState(() => JSON.stringify(pick(saved)));
  const run = useAction();
  // The page refreshes itself; edits in progress are kept.
  const fresh = JSON.stringify(pick(saved));
  useEffect(() => { if (JSON.stringify(f) === base) setF(pick(saved)); setBase(fresh); }, [fresh]); // eslint-disable-line react-hooks/exhaustive-deps
  const changed = JSON.stringify(f) !== base;
  return (
    <section className="card pad gap">
      <h2>Rules for everyone</h2>
      <CheckBox label="Refuse files that would exceed a limit" hint="Turned off, limits are only reported." checked={f.enforce} onChange={enforce => setF({ ...f, enforce })} />
      <div className="columns flush">
        <fieldset><legend>Each personal folder</legend><LimitFields value={f.defaultUser} onChange={defaultUser => setF({ ...f, defaultUser })} /></fieldset>
        <fieldset><legend>Each group folder</legend><LimitFields value={f.defaultGroup} onChange={defaultGroup => setF({ ...f, defaultGroup })} /></fieldset>
        <fieldset>
          <legend>Sharing</legend>
          <CheckBox label="Users may share their folders" checked={f.usersMayShare} onChange={usersMayShare => setF({ ...f, usersMayShare })} />
          <Field label="Shared items per user" hint="0 means any number. Administrators are not limited.">
            <input type="number" min="0" max="10000" disabled={!f.usersMayShare} value={f.maxSharesPerUser} onChange={e => setF({ ...f, maxSharesPerUser: Math.max(0, Math.floor(Number(e.target.value) || 0)) })} />
          </Field>
          <CheckBox label="Links that work without signing in" hint="Turning this off stops existing links too." checked={f.publicLinks} onChange={publicLinks => setF({ ...f, publicLinks })} />
          <Field label="Longest a link may last (days)" hint="0 means links may never end.">
            <input type="number" min="0" max="3650" disabled={!f.publicLinks} value={f.linkMaxDays} onChange={e => setF({ ...f, linkMaxDays: Math.max(0, Math.floor(Number(e.target.value) || 0)) })} />
          </Field>
        </fieldset>
      </div>
      <div className="toolbar end flush">
        <span className="muted">{changed ? 'You have unsaved changes.' : ''}</span>
        <button className="btn" disabled={!changed} onClick={() => setF(pick(saved))}>Discard</button>
        <button className="btn primary" disabled={!changed} onClick={() => run(() => api('PUT', '/admin/storage', f), 'Storage rules saved').then(ok => { if (ok) { setBase(JSON.stringify(f)); reload(); } })}>Apply</button>
      </div>
    </section>
  );
}

function FolderDialog({ folder, onClose, onSaved }: { folder: StorageFolder; onClose: () => void; onSaved: () => void }) {
  const [limit, setLimit] = useState<Limit>({ limit: folder.limit, warn: folder.warn });
  const run = useAction();
  const save = (value: Limit | null, done: string) =>
    run(() => api('PUT', '/admin/storage/folder', { path: folder.path, limit: value }), done).then(ok => { if (ok) { onSaved(); onClose(); } });
  return (
    <Dialog title="Storage limit" subtitle={folder.path} onClose={onClose} footer={<>
      {folder.own && <button className="btn" onClick={() => save(null, 'Back to the default limit')}>Use default</button>}
      <span className="grow" />
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={() => save(limit, 'Limit saved')}>Save</button>
    </>}>
      <div className="stack">
        <p className="muted">Now using {bytes(folder.used)} in {folder.files} files.</p>
        <LimitFields value={limit} onChange={setLimit} />
      </div>
    </Dialog>
  );
}
