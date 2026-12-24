import { useEffect, useState } from 'react';
import { AppWindow, ArrowUpRight, KeyRound, Pencil, Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { AppEntry, AppsAdmin, PortalApp, Principal } from '../types';
import { CheckBox, Confirm, Dialog, Empty, Field, Loading, useAction, useLoad } from '../ui';

/** The apps the signed-in user may open. */
export function Portal() {
  const { data, error } = useLoad(() => api<PortalApp[]>('GET', '/apps'), []);
  if (!data) return <div className="page"><Loading error={error} /></div>;
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Team</span></div><h1>Apps</h1></div></header>
      {data.length === 0 ? <Empty icon={<AppWindow size={28} />} title="No apps yet">Tools your administrator shares with you appear here.</Empty> : (
        <div className="apps">
          {data.map(a => (
            <a key={a.id} className="card app-tile" href={a.address} target="_blank" rel="noreferrer">
              <span className="app-letter" aria-hidden>{a.name.slice(0, 1).toUpperCase()}</span>
              <span><strong>{a.name}</strong><small>{a.description || new URL(a.address).host}</small></span>
              <ArrowUpRight size={16} />
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

/** Where the browser is sent to sign in to an app, once it is signed in here. */
export function Handover() {
  const [error, setError] = useState('');
  useEffect(() => {
    const q = new URLSearchParams(location.search);
    const oidc = q.get('oidc');
    const request = oidc !== null
      ? api<{ location: string }>('POST', '/oidc/continue', { query: oidc })
      : api<{ location: string }>('POST', '/sso/authorize', { app: q.get('app'), state: q.get('state'), rd: q.get('rd') });
    request.then(r => location.replace(r.location), e => setError(e.message));
  }, []);
  return (
    <div className="page">
      {error
        ? <Empty icon={<KeyRound size={28} />} title="Not signed in to the app">{error} <a href="/apps">Back to your apps</a></Empty>
        : <Loading />}
    </div>
  );
}

const BLANK: AppEntry = { id: '', name: '', description: '', upstream: '', url: '', protect: true, everyone: true, users: [], groups: [], redirectUris: [], address: '' };

export function Apps() {
  const { data, error, reload } = useLoad(() => api<AppsAdmin>('GET', '/admin/apps'), []);
  const [editing, setEditing] = useState<{ app: AppEntry; isNew: boolean }>();
  const [remove, setRemove] = useState<AppEntry>();
  const [secret, setSecret] = useState<{ id: string; secret: string }>();
  const run = useAction();
  if (!data) return <div className="page"><Loading error={error} /></div>;
  const newSecret = (id: string) => run(async () => {
    const r = await api<{ secret: string }>('POST', `/admin/apps/${id}/secret`);
    setSecret({ id, secret: r.secret });
  });
  return (
    <div className="page">
      <header className="page-head"><div><div className="crumbs"><span>Administration</span></div><h1>Apps</h1></div></header>
      <div className="toolbar"><button className="btn primary" onClick={() => setEditing({ app: BLANK, isNew: true })}><Plus size={16} />Add an app</button></div>
      <div className="card">
        <table>
          <thead><tr><th>App</th><th>Address</th><th>Sign-in</th><th>Who</th><th aria-label="Actions" /></tr></thead>
          <tbody>{data.apps.length === 0 ? <tr><td className="muted" colSpan={5}>No apps are registered.</td></tr> : data.apps.map(a => (
            <tr key={a.id}>
              <td>{a.name}</td>
              <td><a href={a.address} target="_blank" rel="noreferrer">{a.address}</a></td>
              <td className="muted">{[a.protect && 'At the proxy', a.redirectUris.length > 0 && 'OpenID Connect'].filter(Boolean).join(', ') || 'The app’s own'}</td>
              <td className="muted">{a.everyone ? 'Everyone' : [...a.groups, ...a.users].join(', ') || 'Administrators'}</td>
              <td className="act">
                {a.redirectUris.length > 0 && <button className="icon-btn" title="New client secret" aria-label={`New client secret for ${a.name}`} onClick={() => newSecret(a.id)}><KeyRound size={16} /></button>}
                <button className="icon-btn" title="Edit" aria-label={`Edit ${a.name}`} onClick={() => setEditing({ app: a, isNew: false })}><Pencil size={16} /></button>
                <button className="icon-btn" title="Remove" aria-label={`Remove ${a.name}`} onClick={() => setRemove(a)}><Trash2 size={16} /></button>
              </td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {editing && <Editor {...editing} domain={data.domain} onClose={() => setEditing(undefined)}
        onSaved={(id, s) => { setEditing(undefined); if (s) setSecret({ id, secret: s }); reload(); }} />}
      {secret && <Dialog title="Client secret" subtitle="Copy it into the app now. It is not shown again." onClose={() => setSecret(undefined)}>
        <div className="stack">
          <Field label="Issuer"><input readOnly value={data.issuer} onFocus={e => e.target.select()} /></Field>
          <Field label="Client ID"><input readOnly value={secret.id} onFocus={e => e.target.select()} /></Field>
          <Field label="Client secret"><input readOnly value={secret.secret} onFocus={e => e.target.select()} /></Field>
        </div>
      </Dialog>}
      {remove && <Confirm danger title="Remove app?" action="Remove" onClose={() => setRemove(undefined)}
        message={<>{remove.name} loses its name here and its sign-in. The tool itself is not touched.</>}
        onConfirm={() => run(() => api('DELETE', `/admin/apps/${remove.id}`), 'App removed').then(reload)} />}
    </div>
  );
}

function Editor({ app, isNew, domain, onClose, onSaved }: {
  app: AppEntry; isNew: boolean; domain: string; onClose: () => void; onSaved: (id: string, secret: string | null) => void;
}) {
  const [f, setF] = useState(app);
  const [own, setOwn] = useState(!isNew && app.upstream === '');
  const [uris, setUris] = useState(app.redirectUris.join('\n'));
  const { data: principals } = useLoad(() => api<Principal[]>('GET', '/principals'), []);
  const run = useAction();
  const set = (patch: Partial<AppEntry>) => setF({ ...f, ...patch });
  const toggle = (list: string[], name: string, on: boolean) => on ? [...list, name] : list.filter(n => n !== name);
  const save = () => run(async () => {
    const body = { ...f, upstream: own ? '' : f.upstream, url: own ? f.url : '', protect: !own && f.protect, redirectUris: uris.split('\n').map(u => u.trim()).filter(Boolean) };
    const r = isNew
      ? await api<{ secret: string | null }>('POST', '/admin/apps', body)
      : await api<{ secret: string | null }>('PUT', `/admin/apps/${f.id}`, body);
    onSaved(f.id.trim().toLowerCase(), r.secret);
  }, isNew ? 'App added' : 'App saved');
  return (
    <Dialog title={isNew ? 'Add an app' : app.name} onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" disabled={!f.id || !f.name || !(own ? f.url : f.upstream)} onClick={save}>{isNew ? 'Add app' : 'Save'}</button>
    </>}>
      <div className="stack">
        <Field label="Name"><input autoFocus value={f.name} onChange={e => set({ name: e.target.value })} placeholder="Team wiki" /></Field>
        <Field label="Short name" hint={own ? 'Used as the OpenID Connect client ID.' : `The app is reached at ${f.id || 'name'}.${domain}.`}>
          <input value={f.id} disabled={!isNew} onChange={e => set({ id: e.target.value.toLowerCase() })} placeholder="wiki" /></Field>
        <Field label="Description"><input value={f.description} onChange={e => set({ description: e.target.value })} /></Field>
        <Field label="Where is it?"><select value={own ? 'own' : 'here'} onChange={e => setOwn(e.target.value === 'own')}>
          <option value="here">Publish it under this server’s name, with HTTPS</option>
          <option value="own">It already has its own address</option>
        </select></Field>
        {own
          ? <Field label="Address"><input value={f.url} onChange={e => set({ url: e.target.value })} placeholder="https://tracker.example.lan" /></Field>
          : <>
            <Field label="Runs at" hint="Allow connections from this server only, or people can walk around the sign-in."><input value={f.upstream} onChange={e => set({ upstream: e.target.value })} placeholder="http://192.168.1.20:3000" /></Field>
            <CheckBox label="Require sign-in at the proxy" hint="The app receives the user in the Remote-User, Remote-Name, Remote-Email and Remote-Groups headers."
              checked={f.protect} onChange={protect => set({ protect })} />
          </>}
        <Field label="OpenID Connect redirect addresses" hint="One per line, from the app’s sign-in settings. Leave empty if it does not use OpenID Connect.">
          <textarea rows={2} value={uris} onChange={e => setUris(e.target.value)} placeholder="https://wiki.example/oauth/callback" /></Field>
        <CheckBox label="Everyone with an account may open it" checked={f.everyone} onChange={everyone => set({ everyone })} />
        {!f.everyone && <div className="picks">
          {(principals ?? []).map(p => {
            const key = p.kind === 'g' ? 'groups' : 'users';
            return <CheckBox key={`${p.kind}:${p.name}`} label={p.kind === 'g' ? `${p.display} (group)` : p.display}
              checked={f[key].includes(p.name)} onChange={on => set({ [key]: toggle(f[key], p.name, on) })} />;
          })}
          <small className="muted">Administrators can always open it.</small>
        </div>}
      </div>
    </Dialog>
  );
}
