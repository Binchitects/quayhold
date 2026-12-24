import { useEffect, useState, type ReactNode } from 'react';
import { AlertTriangle, ArchiveRestore, ChevronRight, DatabaseBackup, File as FileIcon, Folder, HardDrive, History, Play, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { AntivirusStatus, BackupContents, BackupInfo, BackupStatus, VersionConfig, VersionStatus } from '../types';
import { CheckBox, Confirm, Dialog, Field, Loading, Tabs, useAction, useLoad } from '../ui';
import { bytes, dateTime } from '../format';

/** Reloads every few seconds while the page is visible. */
function useLive<T>(path: string, seconds: number) {
  const state = useLoad(() => api<T>('GET', path), [path]);
  useEffect(() => {
    const id = setInterval(() => { if (!document.hidden) state.reload(); }, seconds * 1000);
    return () => clearInterval(id);
  }, [seconds]); // eslint-disable-line react-hooks/exhaustive-deps
  return state;
}

/** A settings form that keeps edits while the page refreshes behind it. */
function useForm<T>(saved: T) {
  const [form, setForm] = useState(saved);
  const [base, setBase] = useState(() => JSON.stringify(saved));
  const fresh = JSON.stringify(saved);
  useEffect(() => { if (JSON.stringify(form) === base) setForm(saved); setBase(fresh); }, [fresh]); // eslint-disable-line react-hooks/exhaustive-deps
  return { form, set: (change: Partial<T>) => setForm(f => ({ ...f, ...change })), changed: JSON.stringify(form) !== base, reset: () => setForm(saved), saved: () => setBase(JSON.stringify(form)) };
}

function Num({ label, hint, value, min, max, onChange }: { label: string; hint?: string; value: number; min: number; max: number; onChange: (n: number) => void }) {
  return (
    <Field label={label} hint={hint}>
      <input type="number" min={min} max={max} value={value} onChange={e => onChange(Math.max(0, Math.floor(Number(e.target.value) || 0)))} />
    </Field>
  );
}

function Tile({ icon, label, value, note }: { icon: ReactNode; label: string; value: string; note: string }) {
  return <div className="card stat"><span className="stat-icon">{icon}</span><small>{label}</small><strong>{value}</strong><span className="muted">{note}</span></div>;
}

function Save({ changed, onDiscard, onApply }: { changed: boolean; onDiscard: () => void; onApply: () => void }) {
  return (
    <div className="toolbar end flush">
      <span className="muted">{changed ? 'You have unsaved changes.' : ''}</span>
      <button className="btn" disabled={!changed} onClick={onDiscard}>Discard</button>
      <button className="btn primary" disabled={!changed} onClick={onApply}>Apply</button>
    </div>
  );
}

const TABS = ['Backups', 'Version history', 'Virus scanning'];

export function Protection() {
  const [tab, setTab] = useState(TABS[0]);
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Versions and backup</h1></div></header>
      <Tabs tabs={TABS} value={tab} onChange={setTab} />
      {tab === 'Backups' ? <Backups /> : tab === 'Version history' ? <Versions /> : <Antivirus />}
    </div>
  );
}

function Antivirus() {
  const { data, error } = useLive<AntivirusStatus>('/admin/antivirus', 10);
  if (!data) return <Loading error={error} />;
  const state = !data.enabled ? 'Off' : data.ready ? 'Scanning' : 'Not ready';
  return (
    <>
      {data.enabled && !data.ready && <div className="alert gap"><AlertTriangle size={17} />Uploads are refused until the scanner is ready. It takes a minute or two to start. Without virus signatures, import them with: qhctl antivirus import &lt;folder&gt;</div>}
      <div className="stats">
        <Tile icon={<ShieldCheck size={18} />} label="Virus scanning" value={state} note={data.enabled ? data.engine || 'starting' : 'uploads are not scanned'} />
        {data.ready && <Tile icon={<History size={18} />} label="Signatures" value={data.signatures ?? ''} note={data.date ?? ''} />}
      </div>
      <p className="muted" style={{ marginTop: 16 }}>
        {data.enabled
          ? `Web uploads, upload requests and files saved over the network drive are scanned. Files over ${bytes(data.limit)} are not scanned, and upload requests refuse them.`
          : 'Turn it on from the server with: qhctl config set ANTIVIRUS=on. It needs about 3 GB of memory.'}
      </p>
    </>
  );
}

function Versions() {
  const { data, error, reload } = useLive<VersionStatus>('/admin/versions', 5);
  if (!data) return <Loading error={error} />;
  return <VersionsPage data={data} reload={reload} />;
}

function VersionsPage({ data, reload }: { data: VersionStatus; reload: () => void }) {
  const f = useForm<VersionConfig>(data.config);
  const run = useAction();
  const [path, setPath] = useState('');
  const [purge, setPurge] = useState(false);
  const { totals, store, progress } = data;
  const healthy = store.status === 'healthy';
  return (
    <>
      {progress.paused && <div className="alert gap"><AlertTriangle size={17} />{progress.paused}</div>}
      {progress.error && <div className="alert gap"><AlertTriangle size={17} />{progress.error}</div>}
      <div className="stats">
        <Tile icon={<History size={18} />} label="Versions kept" value={String(totals.versions)} note={`of ${totals.files} files · ${totals.deleted} deleted`} />
        <Tile icon={<DatabaseBackup size={18} />} label="Object store" value={healthy ? 'Healthy' : 'Problem'} note={healthy ? `${store.objects ?? 0} objects · ${bytes(store.bytes ?? 0)}` : store.error ?? store.status} />
        <Tile icon={<HardDrive size={18} />} label="Disk free" value={bytes(data.diskFree)} note={`of ${bytes(data.diskTotal)}`} />
        <Tile icon={<ArchiveRestore size={18} />} label="Waiting to be saved" value={String(progress.pending)} note={progress.lastScan ? `looked ${dateTime(progress.lastScan)}` : 'not looked yet'} />
      </div>
      <section className="card pad gap">
        <h2>Version history</h2>
        <CheckBox label="Keep previous versions of files" hint="Covers network drives and the web. Saved a few seconds after a file is changed." checked={f.form.enabled} onChange={enabled => f.set({ enabled })} />
        <div className="columns flush">
          <fieldset>
            <legend>How long</legend>
            <Num label="Versions per file" value={f.form.maxVersions} min={1} max={1000} onChange={maxVersions => f.set({ maxVersions })} />
            <Num label="Days to keep a version" value={f.form.keepDays} min={1} max={3650} onChange={keepDays => f.set({ keepDays })} />
            <Num label="Days to keep deleted files" value={f.form.deletedDays} min={1} max={3650} onChange={deletedDays => f.set({ deletedDays })} />
          </fieldset>
          <fieldset>
            <legend>What</legend>
            <Num label="Largest file (MB)" hint="Bigger files have no history. Backups still include them." value={f.form.maxFileMb} min={1} max={102400} onChange={maxFileMb => f.set({ maxFileMb })} />
            <Num label="Minutes between versions" hint="Stops a file that is saved constantly from filling the history. 0 keeps every change seen." value={f.form.minMinutes} min={0} max={1440} onChange={minMinutes => f.set({ minMinutes })} />
          </fieldset>
          <fieldset>
            <legend>Space</legend>
            <Num label="Most space for history (GB)" hint="0 means no limit of its own." value={f.form.maxTotalGb} min={0} max={1000000} onChange={maxTotalGb => f.set({ maxTotalGb })} />
            <Num label="Keep this much of the disk free (%)" value={f.form.minFreePercent} min={1} max={90} onChange={minFreePercent => f.set({ minFreePercent })} />
          </fieldset>
        </div>
        <Save changed={f.changed} onDiscard={f.reset} onApply={() => run(() => api('PUT', '/admin/versions', f.form), 'Version settings saved').then(ok => { if (ok) { f.saved(); reload(); } })} />
      </section>
      <section className="card pad gap">
        <h2>Remove history</h2>
        <p className="muted">Forgets the previous versions of a file, or of everything in a folder. The files themselves stay.</p>
        <div className="toolbar flush">
          <input aria-label="File or folder" placeholder="homes/alice/reports" value={path} onChange={e => setPath(e.target.value)} />
          <button className="btn danger" disabled={!path.trim()} onClick={() => setPurge(true)}><Trash2 size={16} />Remove history</button>
        </div>
      </section>
      {purge && <Confirm danger title="Remove history" action="Remove" onClose={() => setPurge(false)} message={<>Permanently remove the previous versions of <b>{path}</b>?</>}
        onConfirm={() => run(() => api('DELETE', '/admin/versions', undefined, { path }), 'History removed').then(ok => { if (ok) { setPath(''); reload(); } })} />}
    </>
  );
}

function Backups() {
  const { data, error, reload } = useLive<BackupStatus>('/admin/backups', 3);
  if (!data) return <Loading error={error} />;
  return <BackupsPage data={data} reload={reload} />;
}

function BackupsPage({ data, reload }: { data: BackupStatus; reload: () => void }) {
  const f = useForm(data.config);
  const run = useAction();
  const [open, setOpen] = useState<BackupInfo>();
  const [remove, setRemove] = useState<BackupInfo>();
  const { job } = data;
  return (
    <>
      {data.error && <div className="alert gap"><AlertTriangle size={17} />{data.error}</div>}
      {job.failed && !job.running && <div className="alert gap"><AlertTriangle size={17} />{job.result}</div>}
      <div className="toolbar">
        <button className="btn primary" disabled={!!job.running} onClick={() => run(() => api('POST', '/admin/backups'), 'Backup started').then(reload)}><Play size={16} />Back up now</button>
        <span className="muted" role="status">
          {job.running ? `${job.running === 'backup' ? 'Backing up' : 'Restoring'}… ${job.done} of ${job.total}` : !job.failed && job.result ? `${job.result} (${dateTime(job.finishedAt)})` : ''}
        </span>
      </div>
      <div className="card">
        {data.backups.length === 0 ? <p className="muted pad">There are no backups yet.</p> : (
          <table>
            <thead><tr><th>Taken</th><th className="narrow-hide">Kind</th><th className="num narrow-hide">Files</th><th className="num narrow-hide">Size</th><th className="narrow-hide">Where</th><th className="act" aria-label="Actions" /></tr></thead>
            <tbody>{data.backups.map(b => (
              <tr key={b.id}>
                <td>{dateTime(b.at)} {b.errors > 0 && <span className="pill warn">{b.errors} not read</span>}</td>
                <td className="muted narrow-hide">{b.kind}</td>
                <td className="num narrow-hide">{b.files}</td>
                <td className="num narrow-hide">{bytes(b.bytes)}</td>
                <td className="narrow-hide">{b.stored && <span className="pill">Object store</span>} {b.mirrored && <span className="pill gold">Backup folder</span>}</td>
                <td className="act nowrap">
                  <button className="btn small" onClick={() => setOpen(b)}><ArchiveRestore size={14} />Restore…</button>{' '}
                  <button className="icon-btn" aria-label={`Delete the backup of ${dateTime(b.at)}`} onClick={() => setRemove(b)}><Trash2 size={16} /></button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
      <p className="note">A backup holds every file, the accounts and passwords, groups, permissions, settings and DNS records. It does not hold version history.</p>
      <section className="card pad gap">
        <h2>Schedule</h2>
        <CheckBox label="Back up automatically" checked={f.form.auto} onChange={auto => f.set({ auto })} />
        <div className="grid2">
          <Num label="Every (hours)" value={f.form.everyHours} min={1} max={720} onChange={everyHours => f.set({ everyHours })} />
          <Num label="Backups to keep" value={f.form.keep} min={1} max={365} onChange={keep => f.set({ keep })} />
        </div>
        <CheckBox label="Also copy each backup to the backup folder on this server" disabled={!data.mirrorAvailable}
          hint="Set the folder with: qhctl config set BACKUP_DIR=/path/on/another/disk. The copies are encrypted; restoring them on another machine needs the key shown by: qhctl backup-key."
          checked={f.form.mirror} onChange={mirror => f.set({ mirror })} />
        {data.mirrorLocked > 0 && <div className="alert"><AlertTriangle size={17} />The backup folder holds {data.mirrorLocked} backup{data.mirrorLocked === 1 ? '' : 's'} made with another recovery key. Set that key with: qhctl config set BACKUP_KEY=…</div>}
        {data.mirrorSameDisk && <div className="alert"><AlertTriangle size={17} />The backup folder is on the same disk as the files, so it would not survive the disk failing.</div>}
        <Save changed={f.changed} onDiscard={f.reset} onApply={() => run(() => api('PUT', '/admin/backups', f.form), 'Backup settings saved').then(ok => { if (ok) { f.saved(); reload(); } })} />
      </section>
      {open && <RestoreDialog backup={open} onClose={() => { setOpen(undefined); reload(); }} />}
      {remove && <Confirm danger title="Delete backup" action="Delete" onClose={() => setRemove(undefined)} message={<>Permanently delete the backup of <b>{dateTime(remove.at)}</b>?</>}
        onConfirm={() => run(() => api('DELETE', `/admin/backups/${remove.id}`), 'Backup deleted').then(reload)} />}
    </>
  );
}

function RestoreDialog({ backup, onClose }: { backup: BackupInfo; onClose: () => void }) {
  const [path, setPath] = useState('');
  const [ask, setAsk] = useState<'folder' | 'all'>();
  const run = useAction();
  const { data, error } = useLoad(() => api<BackupContents>('GET', `/admin/backups/${backup.id}`, undefined, { path }), [path]);
  const parts = path ? path.split('/') : [];
  const restore = (under: string) =>
    run(() => api('POST', `/admin/backups/${backup.id}/restore`, { path: under }), 'Restore started').then(ok => { if (ok) onClose(); });
  return (
    <Dialog title="Restore" subtitle={`Backup of ${dateTime(backup.at)}`} icon={<ArchiveRestore size={20} />} onClose={onClose} width={680}
      footer={<>
        <button className="btn danger" onClick={() => setAsk('all')}>Restore everything</button>
        <span className="grow" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={parts.length < 2} onClick={() => setAsk('folder')}>Restore this folder</button>
      </>}>
      <nav className="crumbs" aria-label="Folder in the backup">
        <a onClick={() => setPath('')}>Backup</a>
        {parts.map((p, i) => <span key={i}><ChevronRight size={14} /><a onClick={() => setPath(parts.slice(0, i + 1).join('/'))}>{p}</a></span>)}
      </nav>
      {!data ? <Loading error={error} /> : (
        <div className="scroll-list">
          <table>
            <tbody>
              {data.folders.map(n => <tr key={n}><td><a className="entry" onClick={() => setPath(path ? `${path}/${n}` : n)}><Folder size={16} />{n}</a></td><td /></tr>)}
              {data.files.map(x => <tr key={x.name}><td><span className="entry"><FileIcon size={16} />{x.name}</span></td><td className="num muted">{bytes(x.size)}</td></tr>)}
            </tbody>
          </table>
        </div>
      )}
      {ask && <Confirm danger={ask === 'all'} title={ask === 'all' ? 'Restore everything' : 'Restore folder'} action="Restore" onClose={() => setAsk(undefined)}
        onConfirm={() => restore(ask === 'all' ? '' : path)}
        message={ask === 'all'
          ? 'Accounts, passwords, groups, permissions, settings, DNS records and files are put back as they were. Passwords are those of that day, the administrator\u2019s included, and accounts created since then are removed. Files added since then stay. Everyone is signed out.'
          : <>Files in <b>{path}</b> are put back as they were. Files added since then stay.</>} />}
    </Dialog>
  );
}
