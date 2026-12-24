import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import {
  Activity, AppWindow, Bell, ChartLine, Database, DatabaseBackup, FolderClosed, FolderTree, Gauge, Globe, HardDrive, KeyRound, LogOut, Menu as MenuIcon,
  ScrollText, Search as SearchIcon, Server, Share2, ShieldCheck, Users, UsersRound,
} from 'lucide-react';
import { api, setCsrf, whenSignedOut } from './api';
import { navigate, usePath } from './router';
import { Avatar, useLoad } from './ui';
import type { Me, MyFolder, Notices } from './types';
import { PublicLink } from './pages/PublicLink';
import { UploadRequest } from './pages/UploadRequest';
import { Notifications, NOTICES_READ } from './pages/Notifications';
import { Monitor } from './pages/Monitor';
import { Storage, Usage } from './pages/Storage';
import { Login } from './pages/Login';
import { Files } from './pages/Files';
import { Directory } from './pages/Directory';
import { Account, MustChange } from './pages/Account';
import { Shared } from './pages/Shared';
import { Overview } from './pages/Overview';
import { Shares } from './pages/Shares';
import { Policy } from './pages/Policy';
import { Events } from './pages/Events';
import { Sessions } from './pages/Sessions';
import { Dns } from './pages/Dns';
import { Protection } from './pages/Protection';
import { Search } from './pages/Search';
import { MustEnrol } from './pages/TwoFactor';
import { Apps, Handover, Portal } from './pages/Apps';

const ADMIN_PAGES: Record<string, () => ReactNode> = {
  '/admin': () => <Overview />, '/admin/monitor': () => <Monitor />, '/admin/storage': () => <Storage />, '/admin/backup': () => <Protection />, '/admin/directory': () => <Directory />, '/admin/shares': () => <Shares />,
  '/admin/policy': () => <Policy />, '/admin/events': () => <Events />, '/admin/sessions': () => <Sessions />, '/admin/dns': () => <Dns />, '/admin/apps': () => <Apps />,
};

const MeContext = createContext<Me>(null!);
export const useMe = () => useContext(MeContext);

export function App() {
  // A link works without an account, so it never asks who is there.
  if (location.pathname.startsWith('/s/')) return <PublicLink token={location.pathname.slice(3)} />;
  if (location.pathname.startsWith('/u/')) return <UploadRequest token={location.pathname.slice(3)} />;
  return <SignedIn />;
}

function SignedIn() {
  const [me, setMe] = useState<Me | null>();
  const path = usePath();
  const load = () => api<Me>('GET', '/me').then(m => { setCsrf(m.csrf); setMe(m); }, () => setMe(null));
  useEffect(() => { whenSignedOut(() => setMe(null)); load(); }, []);
  if (me === undefined) return null;
  if (me === null) return <Login onSignedIn={() => { if (path === '/signin') navigate('/', true); load(); }} />;
  const signOut = () => api('POST', '/logout').finally(() => setMe(null));
  return (
    <MeContext.Provider value={me}>
      {me.mustChange ? <MustChange onDone={load} onSignOut={signOut} />
        : me.mustEnrol ? <MustEnrol onDone={load} onSignOut={signOut} />
        : path === '/sso' ? <Handover />
        : <Shell path={path} onSignOut={signOut} />}
    </MeContext.Provider>
  );
}

type NavItem = [to: string, label: string, icon: ReactNode];

function Shell({ path, onSignOut }: { path: string; onSignOut: () => void }) {
  const me = useMe();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);

  const files: NavItem[] = [
    [`/files/homes/${me.uid}`, 'My files', <FolderClosed />],
    ['/search', 'Search', <SearchIcon />],
    ['/shared', 'Shared with me', <Share2 />],
    ['/files/groups', 'Group folders', <UsersRound />],
    ['/apps', 'Apps', <AppWindow />],
    ['/notifications', 'Notifications', <Bell />],
  ];
  const unread = useUnread(path);
  const admin: NavItem[] = [
    ['/admin', 'Overview', <Gauge />],
    ['/admin/monitor', 'Performance', <ChartLine />],
    ['/files', 'All files', <HardDrive />],
    ['/admin/directory', 'Users and groups', <Users />],
    ['/admin/shares', 'Shared folders', <FolderTree />],
    ['/admin/apps', 'App registry', <AppWindow />],
    ['/admin/storage', 'Storage limits', <Database />],
    ['/admin/backup', 'Versions and backup', <DatabaseBackup />],
    ['/admin/policy', 'Security policy', <ShieldCheck />],
    ['/admin/events', 'Event viewer', <ScrollText />],
    ['/admin/sessions', 'Sessions', <Activity />],
    ['/admin/dns', 'DNS manager', <Globe />],
  ];
  // The most specific link that matches wins, so "All files" is not lit inside "My files".
  const active = [...files, ...(me.admin ? admin : [])]
    .map(i => i[0]).filter(to => path === to || (to !== '/admin' && path.startsWith(`${to}/`))).sort((a, b) => b.length - a.length)[0];

  const link = ([to, label, icon]: NavItem) => (
    <a key={to} href={to} className={to === active ? 'on' : ''} aria-current={to === active ? 'page' : undefined}
      onClick={e => { if (e.metaKey || e.ctrlKey) return; e.preventDefault(); navigate(to); }}>{icon}{label}{to === '/notifications' && unread > 0 && <span className="count" aria-label={`${unread} unread`}>{unread}</span>}</a>
  );

  let page: ReactNode;
  if (path === '/' || path === '/signin') page = <Files path={`homes/${me.uid}`} />;
  else if (path === '/files' || path.startsWith('/files/')) page = <Files path={decodeURIComponent(path.slice(7))} />;
  else if (path === '/search') page = <Search />;
  else if (path === '/shared') page = <Shared />;
  else if (path === '/apps') page = <Portal />;
  else if (path === '/notifications') page = <Notifications />;
  else if (path === '/account') page = <Account />;
  else if (me.admin && ADMIN_PAGES[path]) page = ADMIN_PAGES[path]();
  else page = <div className="page"><div className="empty"><Server size={28} /><h3>Page not found</h3></div></div>;

  return (
    <div className={open ? 'shell open' : 'shell'}>
      <button className="icon-btn burger" onClick={() => setOpen(!open)} aria-label="Menu"><MenuIcon size={20} /></button>
      <aside>
        <div className="brand"><span><FolderClosed size={17} /></span>Quay<em>hold</em></div>
        <nav>
          <h4>Files</h4>{files.map(link)}
          {me.admin && <><h4>Administration</h4>{admin.map(link)}</>}
        </nav>
        <MyStorage path={path} />
        <div className="who">
          <Avatar name={me.name} />
          <div><strong>{me.name}</strong><small>{me.admin ? 'System admin' : me.uid}</small></div>
          <button className="icon-btn" title="Your account" aria-label="Your account" onClick={() => navigate('/account')}><KeyRound size={17} /></button>
          <button className="icon-btn" title="Sign out" aria-label="Sign out" onClick={onSignOut}><LogOut size={17} /></button>
        </div>
      </aside>
      <main onClick={() => open && setOpen(false)}>{page}</main>
    </div>
  );
}

/** How many notifications are unread; asked again now and then while the page is in view. */
function useUnread(path: string) {
  const [unread, setUnread] = useState(0);
  useEffect(() => {
    const ask = () => { if (!document.hidden) api<Notices>('GET', '/notices').then(n => setUnread(n.unread), () => {}); };
    ask();
    const timer = setInterval(ask, 30_000);
    window.addEventListener(NOTICES_READ, ask);
    return () => { clearInterval(timer); window.removeEventListener(NOTICES_READ, ask); };
  }, [path]);
  return unread;
}

/** The user's own folder, in the sidebar. */
function MyStorage({ path }: { path: string }) {
  const me = useMe();
  const { data } = useLoad(() => api<MyFolder[]>('GET', '/storage'), [path]);
  const home = data?.find(f => f.path === `homes/${me.uid}`);
  return home ? <div className="my-storage"><small>Your storage</small><Usage {...home} /></div> : null;
}
