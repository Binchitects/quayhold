import type { Ace, DirectoryData, Entry, Listing, Security, User } from '../types';

const now = 1798000000;
const entry = (name: string, dir: boolean, size: number, days: number, owner: string, shared = false, share: string | null = null): Entry =>
  ({ name, dir, size, modified: now - days * 86400, owner, shared, share });

const user = (uid: string, name: string, extra: Partial<User> = {}): User => ({
  uid, name, dn: `uid=${uid},ou=people,dc=quayhold,dc=home,dc=arpa`, ou: 'ou=people,dc=quayhold,dc=home,dc=arpa', state: 'active',
  mail: `${uid}@quayhold.home.arpa`, phone: '', title: '', department: '', office: '', description: '', manager: '',
  disabled: false, locked: false, mustChange: false, cannotChange: false, neverExpires: false,
  expires: null, created: now - 9e6, lastLogin: now - 4000, passwordSet: now - 5e6, uidNumber: 20000, groups: ['everyone'], ...extra,
});

const staff = 'ou=Staff,ou=people,dc=quayhold,dc=home,dc=arpa';
const directory: DirectoryData = {
  root: 'ou=people,dc=quayhold,dc=home,dc=arpa', domain: 'quayhold.home.arpa', twoFactor: [],
  ous: [
    { dn: 'ou=people,dc=quayhold,dc=home,dc=arpa', name: 'Users', parent: null, description: 'All user accounts' },
    { dn: staff, name: 'Staff', parent: 'ou=people,dc=quayhold,dc=home,dc=arpa', description: '' },
    { dn: 'ou=Guests,ou=people,dc=quayhold,dc=home,dc=arpa', name: 'Guests', parent: 'ou=people,dc=quayhold,dc=home,dc=arpa', description: 'Temporary accounts' },
  ],
  users: [
    user('admin', 'Administrator', { description: 'Built-in account for administering the server', groups: ['everyone', 'admins'] }),
    user('amelia', 'Amelia Hart', { title: 'Design lead', department: 'Design', groups: ['everyone', 'design'] }),
    user('jonas', 'Jonas Becker', { title: 'Accountant', department: 'Finance', groups: ['everyone', 'finance'] }),
    user('priya', 'Priya Nair', { title: 'Engineer', department: 'Engineering', state: 'mustChange', mustChange: true }),
    user('marco', 'Marco Rossi', { department: 'Design', state: 'locked', locked: true }),
    user('nina', 'Nina Kowalski', { state: 'disabled', disabled: true, lastLogin: null }),
  ],
  groups: [
    { name: 'admins', dn: '', description: 'Full control of the server', members: ['admin'], builtin: true, hasFolder: false, except: null, label: null, managed: false },
    { name: 'everyone', dn: '', description: 'Everyone with an account', members: ['admin', 'amelia', 'jonas'], builtin: true, hasFolder: false, except: null, label: null, managed: false },
    { name: 'design', dn: '', description: 'Design team', members: ['amelia'], builtin: false, hasFolder: true, except: null, label: null, managed: false },
    { name: 'finance', dn: '', description: 'Finance and accounting', members: ['jonas'], builtin: false, hasFolder: true, except: null, label: null, managed: false },
  ],
};

const listings: Record<string, Entry[]> = {
  '': [entry('homes', true, 0, 2, 'System'), entry('groups', true, 0, 4, 'System'), entry('shares', true, 0, 9, 'System')],
  'homes/amelia': [
    entry('Brand refresh', true, 0, 1, 'amelia', true), entry('Client decks', true, 0, 3, 'amelia', true, 'decks'),
    entry('Invoices', true, 0, 12, 'amelia'), entry('Photography', true, 0, 20, 'amelia'),
    entry('Studio handbook.pdf', false, 2_480_000, 2, 'amelia'), entry('Roadmap 2027.xlsx', false, 84_000, 5, 'amelia'),
    entry('Kickoff notes.docx', false, 31_000, 8, 'amelia'), entry('Moodboard.png', false, 6_900_000, 15, 'amelia'),
  ],
};

const aces: Ace[] = [
  { kind: 'u', name: 'amelia', display: 'Amelia Hart', level: 'full', source: 'owner', from: 'homes/amelia', expires: null, by: '' },
  { kind: 'g', name: 'design', display: 'design', level: 'modify', source: 'grant', from: 'homes/amelia/Brand refresh', expires: null, by: 'amelia' },
  { kind: 'u', name: 'jonas', display: 'Jonas Becker', level: 'read', source: 'grant', from: 'homes/amelia/Brand refresh', expires: now + 30 * 86400, by: 'amelia' },
];

export function mock(method: string, path: string, _body: unknown, query?: Record<string, unknown>): unknown {
  const signedOut = new URLSearchParams(location.search).has('signedout') || location.pathname === '/signin';
  if (path === '/me') {
    if (signedOut) throw new Error('signed out');
    return { uid: 'admin', name: 'Administrator', admin: true, mustChange: false, csrf: 'x', server: '192.168.1.10', domain: 'quayhold.home.arpa', minLength: 10, complexity: false, twoFactor: false, mustEnrol: false };
  }
  if (path === '/links') return { enabled: true, maxDays: 30, links: [{ id: 'a1', path: 'homes/amelia', by: 'amelia', created: 1798000000, expires: 1798600000, downloads: 0, protected: true, dir: true, url: '/u/demo', upload: { title: 'Signed contracts', files: 3, bytes: 4200000, maxFiles: 50 } }] };
  if (path === '/fs') {
    const p = String(query?.path ?? '');
    return { path: p, entries: listings[p] ?? [], canWrite: p !== '', canManage: p !== '', smb: p ? `\\\\192.168.1.10\\users\\${p.replace('homes/', '').replaceAll('/', '\\')}` : null } satisfies Listing;
  }
  if (path === '/apps' || path === '/admin/apps') {
    const apps = [
      { id: 'wiki', name: 'Team wiki', description: 'How we work', upstream: 'http://192.168.1.20:3000', url: '', protect: true, everyone: true, users: [], groups: [], redirectUris: [], address: 'https://wiki.quayhold.home.arpa/' },
      { id: 'tracker', name: 'Issue tracker', description: '', upstream: '', url: 'https://tracker.lan.example', protect: false, everyone: false, users: [], groups: ['design'], redirectUris: ['https://tracker.lan.example/callback'], address: 'https://tracker.lan.example' },
    ];
    return path === '/apps' ? apps : { apps, domain: 'quayhold.home.arpa', issuer: 'https://quayhold.home.arpa/api/oidc' };
  }
  if (path === '/admin/antivirus') return { enabled: true, ready: true, engine: 'ClamAV 1.4.6', signatures: '28221', date: 'Thu Dec 24 09:25:00 2026', limit: 524288000 };
  if (path === '/notices') return { unread: 2, watches: ['groups/design'], items: [
    { id: 3, at: 1798100000, text: '3 files received for “Signed contracts”', link: '/files/homes/amelia', read: false },
    { id: 2, at: 1798000000, text: 'jonas shared “Budget 2027” with you', link: '/shared', read: false },
    { id: 1, at: 1797900000, text: 'Files in “groups/design”: 2 added', link: '/files/groups/design', read: true }] };
  if (path.endsWith('/request')) return { title: 'Signed contracts', by: 'amelia', expires: 1798600000, maxFile: 1073741824, filesLeft: 47, bytesLeft: 5368709120 };
  if (path === '/search') return { more: false, indexing: false, results: [
    { path: 'groups/design/Brand guide.docx', name: 'Brand guide.docx', dir: false, size: 48211, modified: now - 86400, snippet: [{ text: 'colours and type for the ', hit: false }, { text: 'quarterly', hit: true }, { text: ' report cover', hit: false }] },
    { path: 'homes/amelia/Quarterly', name: 'Quarterly', dir: true, size: 0, modified: now - 4e5, snippet: [] },
  ] };
  if (path === '/fs/security') return { path: String(query?.path), isDir: true, canManage: true, owner: 'amelia', entries: aces } satisfies Security;
  if (path === '/principals') return [...directory.users.map(u => ({ kind: 'u', name: u.uid, display: u.name })), ...directory.groups.map(g => ({ kind: 'g', name: g.name, display: g.name }))];
  if (path === '/fs/effective') return { read: true, write: false, full: false, via: ['Jonas Becker: Read'] };
  if (path === '/admin/directory') return directory;
  if (method !== 'GET') return undefined;
  throw new Error('This screen is not part of the preview yet.');
}
