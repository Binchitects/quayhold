export type Me = {
  uid: string; name: string; admin: boolean; mustChange: boolean; cannotChange: boolean; csrf: string;
  server: string; domain: string; minLength: number; complexity: boolean; twoFactor: boolean; mustEnrol: boolean;
};
export type Entry = {
  name: string; dir: boolean; size: number; modified: number;
  owner: string; shared: boolean; share: string | null;
};
export type Listing = {
  path: string; entries: Entry[]; canWrite: boolean; canManage: boolean; smb: string | null;
};
export type Level = 'full' | 'modify' | 'read' | 'none';
export type Ace = {
  kind: 'u' | 'g'; name: string; display: string; level: Level;
  source: 'owner' | 'group' | 'admins' | 'grant'; from: string; expires: number | null; by: string;
};
export type Security = { path: string; isDir: boolean; canManage: boolean; owner: string; entries: Ace[] };
export type Principal = { kind: 'u' | 'g'; name: string; display: string; managed?: boolean };
export type Effective = { read: boolean; write: boolean; full: boolean; via: string[] };

export type Ou = { dn: string; name: string; parent: string | null; description: string };
export type UserState = 'active' | 'disabled' | 'locked' | 'expired' | 'mustChange';
export type User = {
  uid: string; name: string; dn: string; ou: string; state: UserState;
  mail: string; phone: string; title: string; department: string; office: string; description: string; manager: string;
  disabled: boolean; locked: boolean; mustChange: boolean; cannotChange: boolean; neverExpires: boolean;
  expires: number | null; created: number | null; lastLogin: number | null; passwordSet: number | null;
  uidNumber: number; groups: string[];
};
export type Except = { include: string[]; users: string[]; groups: string[] };
export type Group = { name: string; dn: string; description: string; members: string[]; builtin: boolean; hasFolder: boolean; except: Except | null; label: string | null; managed: boolean };
export type DirectoryData = { root: string; domain: string; ous: Ou[]; users: User[]; groups: Group[]; twoFactor: string[] };

export type SharedItem = { dir: boolean; path: string; via: string | null; level: Level; expires: number | null; by: string };
export type Health = { at: number; folders: number; fixed: string[]; pruned: string[]; error: string | null };
export type Overview = {
  services: { name: string; up: boolean }[];
  disk: { used: number; total: number }; memory: { used: number; total: number }; load: string[];
  users: number; groups: number; sessions: number; failedLogins: number;
  attention: { uid: string; name: string; state: UserState }[];
  health: Health | null;
  dns: Partial<Record<'queries' | 'answered' | 'nxdomain' | 'forwarded' | 'refused', number>>;
  usage: { name: string; bytes: number }[];
};
export type Share = {
  name: string; path: string; comment: string; enabled: boolean; hidden: boolean; readOnly: boolean;
  hostsAllow: string; maxConnections: number; connections: number; missing: boolean; builtin: boolean;
};
export type Rule = { path: string; kind: 'u' | 'g'; name: string; level: Level; by: string; expires: number | null };
export type SharesData = { server: string; shares: Share[]; rules: Rule[]; health: Health | null };
export type Sessions = {
  web: { id: string; uid: string; ip: string; started: number; seen: number }[];
  smb: { user: string; client: string; dialect: string; encryption: string; shares: string[] }[];
  files: { folder: string; name: string }[];
};
export type Policy = {
  min_length: number; complexity: boolean; max_age_days: number; min_age_days: number; history: number;
  lockout_threshold: number; lockout_minutes: number; lockout_window: number; session_hours: number; audit_days: number;
  smb_audit: string; smb_min_protocol: string; smb_encrypt: string; smb_hosts_allow: string; smb_idle_minutes: number;
  reconcile_minutes: number; smb_admin_share: boolean; users_may_share: boolean; max_shares_per_user: number; public_links: boolean; link_max_days: number; two_factor: string;
};
export type Event = { ts: string; source: 'web' | 'smb'; actor: string; ip: string; action: string; detail: string; ok: boolean };
export type Events = { total: number; pages: number; page: number; events: Event[] };
export type DnsRecord = { name: string; kind: string; value: string; ttl?: number };
export type DnsData = { domain: string; zones: string[]; records: DnsRecord[] };
export type Attributes = { dn: string; attributes: { name: string; values: string[] }[] };

export type Sample = {
  t: number; cpu: number; memory: number; load: number; disk_read: number; disk_write: number; disk_iops: number; disk_busy: number;
  smb_in: number; smb_out: number; web_in: number; web_out: number; web_requests: number; dns_in: number; dns_out: number; dns_queries: number;
  disk_used: number; smb_sessions: number; web_sessions: number;
};
export type Metrics = {
  series: Sample[]; cpus: number; memory: { used: number; total: number }; disk: { used: number; total: number };
  dns: { queries?: number; answered?: number; forwarded?: number; nxdomain?: number; refused?: number; top_names?: [string, number][]; top_clients?: [string, number][] };
  files: { path: string; network: number; web: number; last: number }[];
};
export type Limit = { limit: number; warn: number };
export type StorageFolder = { path: string; used: number; files: number; limit: number; warn: number; state: string; own: boolean };
export type Storage = {
  enforce: boolean; defaultUser: Limit; defaultGroup: Limit; usersMayShare: boolean; maxSharesPerUser: number; publicLinks: boolean; linkMaxDays: number; at: number; folders: StorageFolder[];
};
export type MyFolder = { path: string; used: number; limit: number; state: string };
export type LinkInfo = { id: string; path: string; by: string; created: number; expires: number | null; downloads: number; protected: boolean; dir: boolean; url: string; upload: { title: string; files: number; bytes: number; maxFiles: number } | null };
export type RequestInfo = { title: string; by: string; expires: number | null; maxFile: number; filesLeft: number; bytesLeft: number };
export type Notice = { id: number; at: number; text: string; link: string; read: boolean };
export type Notices = { unread: number; items: Notice[]; watches: string[] };
export type Links = { enabled: boolean; maxDays: number; links: LinkInfo[] };
export type PublicItem = { name: string; dir: boolean; size: number; by: string; expires: number | null; entries: { name: string; dir: boolean; size: number; modified: number }[] };
export type FileVersions = {
  path: string; exists: boolean; canRestore: boolean; enabled: boolean;
  versions: { id: number; at: number; modified: number; size: number; current: boolean }[];
};
export type DeletedFile = { path: string; deletedAt: number; size: number; modified: number; id: number; versions: number };
export type VersionConfig = {
  enabled: boolean; maxVersions: number; keepDays: number; deletedDays: number; maxFileMb: number; maxTotalGb: number; minMinutes: number; minFreePercent: number;
};
export type VersionStatus = {
  config: VersionConfig;
  progress: { lastScan: number; pending: number; paused: string | null; error: string | null };
  totals: { files: number; deleted: number; versions: number; bytes: number; stored: number };
  store: { status: string; objects?: number; bytes?: number; error?: string };
  diskFree: number; diskTotal: number;
};
export type BackupInfo = { id: string; at: number; kind: string; files: number; bytes: number; errors: number; stored: boolean; mirrored: boolean };
export type BackupStatus = {
  config: { auto: boolean; everyHours: number; keep: number; mirror: boolean };
  job: { running: string | null; done: number; total: number; finishedAt: number; result: string | null; failed: boolean };
  backups: BackupInfo[]; error: string | null; mirrorAvailable: boolean; mirrorSameDisk: boolean; mirrorLocked: number;
};
export type BackupContents = { folders: string[]; files: { name: string; size: number }[] };

export interface PortalApp { id: string; name: string; description: string; address: string }
export interface AppEntry extends PortalApp { upstream: string; url: string; protect: boolean; everyone: boolean; users: string[]; groups: string[]; redirectUris: string[] }
export interface AppsAdmin { apps: AppEntry[]; domain: string; issuer: string }
export interface SearchHit { path: string; name: string; dir: boolean; size: number; modified: number; snippet: { text: string; hit: boolean }[] }
export interface SearchResults { results: SearchHit[]; more: boolean; indexing: boolean }

export interface AntivirusStatus { enabled: boolean; ready: boolean; engine: string; signatures: string | null; date: string | null; limit: number }
