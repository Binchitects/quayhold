import { useState } from 'react';
import { Download, History as HistoryIcon, RotateCcw, Trash2 } from 'lucide-react';
import { api, link } from '../api';
import type { DeletedFile, FileVersions } from '../types';
import { Confirm, Dialog, Empty, Loading, useAction, useLoad } from '../ui';
import { bytes, dateTime } from '../format';

/** The "Previous versions" tab of a file's properties. */
export function VersionsTab({ path }: { path: string }) {
  const { data, error, reload } = useLoad(() => api<FileVersions>('GET', '/versions', undefined, { path }), [path]);
  const [ask, setAsk] = useState<number>();
  const [busy, setBusy] = useState(false);
  const run = useAction();
  if (!data) return <Loading error={error} />;
  const restore = (id: number) => {
    setBusy(true);
    run(() => api('POST', '/versions/restore', { path, id }), 'Version restored').then(() => { setBusy(false); reload(); });
  };
  if (data.versions.length === 0) {
    return <Empty icon={<HistoryIcon size={30} />} title="No versions yet">{data.enabled ? 'A copy is saved a few seconds after a file is changed.' : 'Version history is turned off.'}</Empty>;
  }
  return (
    <>
      <div className="scroll-list">
        <table>
          <thead><tr><th>Saved</th><th className="num">Size</th><th className="act" aria-label="Actions" /></tr></thead>
          <tbody>{data.versions.map(v => (
            <tr key={v.id}>
              <td>{dateTime(v.modified)} {v.current && <span className="pill good">Current</span>}</td>
              <td className="num muted">{bytes(v.size)}</td>
              <td className="act nowrap">
                <a className="btn small ghost" href={link('/versions/download', { path, id: v.id })}><Download size={14} />Download</a>
                {data.canRestore && !v.current && <button className="btn small" disabled={busy} onClick={() => setAsk(v.id)}><RotateCcw size={14} />Restore</button>}
              </td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {ask !== undefined && <Confirm title="Restore this version" action="Restore" onClose={() => setAsk(undefined)} onConfirm={() => restore(ask)}
        message="The file is replaced with this version. What it holds now is kept as a version, so you can change your mind." />}
    </>
  );
}

/** Files deleted from a folder that can still be brought back. */
export function DeletedDialog({ path, onClose }: { path: string; onClose: () => void }) {
  const { data, error, reload } = useLoad(() => api<DeletedFile[]>('GET', '/versions/deleted', undefined, { path }), [path]);
  const [busy, setBusy] = useState(false);
  const run = useAction();
  const restore = (f: DeletedFile) => {
    setBusy(true);
    run(() => api('POST', '/versions/restore', { path: f.path, id: f.id }), 'File restored').then(() => { setBusy(false); reload(); });
  };
  return (
    <Dialog title="Deleted files" subtitle={path || 'All folders'} icon={<Trash2 size={20} />} onClose={onClose} width={720}
      footer={<button className="btn primary" onClick={onClose}>Close</button>}>
      {!data ? <Loading error={error} /> : data.length === 0 ? <Empty icon={<Trash2 size={30} />} title="Nothing to restore">Files deleted from here appear in this list.</Empty> : (
        <div className="scroll-list">
          <table>
            <thead><tr><th>File</th><th>Deleted</th><th className="num">Size</th><th className="act" aria-label="Actions" /></tr></thead>
            <tbody>{data.map(f => (
              <tr key={f.path}>
                <td className="clip" title={f.path}>{path ? f.path.slice(path.length + 1) : f.path}</td>
                <td className="muted">{dateTime(f.deletedAt)}</td>
                <td className="num muted">{bytes(f.size)}</td>
                <td className="act nowrap">
                  <a className="btn small ghost" href={link('/versions/download', { path: f.path, id: f.id })} aria-label={`Download ${f.path}`}><Download size={14} /></a>
                  <button className="btn small" disabled={busy} onClick={() => restore(f)}><RotateCcw size={14} />Restore</button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </Dialog>
  );
}
