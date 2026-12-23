import { File as FileIcon, Folder, Share2 } from 'lucide-react';
import { api, link } from '../api';
import { navigate } from '../router';
import type { SharedItem } from '../types';
import { Empty, Loading, useLoad } from '../ui';
import { date } from '../format';
import { LEVEL_NAME } from './Security';

export function Shared() {
  const { data, error } = useLoad(() => api<SharedItem[]>('GET', '/shared'), []);
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Files</span></div><h1>Shared with me</h1></div></header>
      <div className="card gap">
        {!data ? <Loading error={error} /> : data.length === 0 ? <Empty icon={<Share2 size={34} />} title="Nothing shared with you yet" /> : (
          <table>
            <thead><tr><th>Name</th><th>Shared by</th><th>Through</th><th>Your access</th><th>Ends</th></tr></thead>
            <tbody>{data.map(s => {
              const open = () => s.dir ? navigate(`/files/${s.path.split('/').map(encodeURIComponent).join('/')}`) : location.assign(link('/fs/download', { path: s.path }));
              return (
                <tr key={s.path + s.via} tabIndex={0} onDoubleClick={open} onKeyDown={e => e.key === 'Enter' && open()}>
                  <td className="name"><div>{s.dir ? <Folder className="ficon folder" /> : <FileIcon className="ficon" />}<span><a onClick={open}>{s.path.split('/').pop()}</a><small>{s.path}</small></span></div></td>
                  <td className="muted">{s.by || '—'}</td>
                  <td className="muted">{s.via ? `Group ${s.via}` : 'You'}</td>
                  <td><span className="pill">{LEVEL_NAME[s.level]}</span></td>
                  <td className="muted">{s.expires ? date(s.expires) : 'No end date'}</td>
                </tr>
              );
            })}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}
