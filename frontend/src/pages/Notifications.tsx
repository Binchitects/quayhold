import { useEffect } from 'react';
import { Bell, Eye, EyeOff, Trash2 } from 'lucide-react';
import { api } from '../api';
import { navigate } from '../router';
import type { Notices } from '../types';
import { Empty, Loading, useAction, useLoad } from '../ui';
import { dateTime } from '../format';

/** The sidebar listens for this to refresh its count. */
export const NOTICES_READ = 'notices-read';

export function Notifications() {
  const { data, error, reload } = useLoad(() => api<Notices>('GET', '/notices'), []);
  const run = useAction();
  useEffect(() => {
    if (data?.unread) api('POST', '/notices/read').then(() => window.dispatchEvent(new Event(NOTICES_READ)), () => {});
  }, [data]);
  return (
    <div className="page">
      <header className="page-head">
        <h1>Notifications</h1>
        {!!data?.items.length && <button className="btn ghost" onClick={() => run(() => api('DELETE', '/notices')).then(ok => { if (ok) reload(); })}><Trash2 size={16} />Clear all</button>}
      </header>
      <div className="card">
        {!data ? <Loading error={error} /> : data.items.length === 0 ? (
          <Empty icon={<Bell size={34} />} title="Nothing new">You hear here when something is shared with you, files arrive for a request, or a folder you watch changes.</Empty>
        ) : (
          <ul className="members notices">{data.items.map(n => (
            <li key={n.id} className={n.read ? '' : 'unread'}>
              <Bell size={17} />
              <span><a href={n.link} onClick={e => { e.preventDefault(); navigate(n.link); }}>{n.text}</a><small>{dateTime(n.at)}</small></span>
            </li>
          ))}</ul>
        )}
      </div>
      {!!data?.watches.length && <>
        <h2>Watched folders</h2>
        <div className="card">
          <ul className="members notices">{data.watches.map(w => (
            <li key={w}>
              <Eye size={17} />
              <span><a href={`/files/${w}`} onClick={e => { e.preventDefault(); navigate(`/files/${w}`); }}>{w}</a></span>
              <button className="icon-btn" aria-label={`Stop watching ${w}`} onClick={() => run(() => api('PUT', '/watch', { path: w, on: false })).then(ok => { if (ok) reload(); })}><EyeOff size={15} /></button>
            </li>
          ))}</ul>
        </div>
      </>}
    </div>
  );
}
