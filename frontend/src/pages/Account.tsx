import { useState, type FormEvent } from 'react';
import { Copy, KeyRound } from 'lucide-react';
import { api } from '../api';
import { useMe } from '../app';
import { Field, useAction, useLoad, useToast } from '../ui';
import type { MyFolder } from '../types';
import { Usage } from './Storage';
import { TwoFactor } from './TwoFactor';

export function PasswordForm({ onDone }: { onDone?: () => void }) {
  const me = useMe();
  const [current, setCurrent] = useState('');
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const run = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await run(() => api('POST', '/password', { current, password }), 'Password changed. It applies to the web and to network drives.')) {
      setCurrent(''); setPassword(''); setAgain(''); onDone?.();
    }
  }
  return (
    <form className="stack" onSubmit={submit}>
      <Field label="Current password"><input type="password" autoComplete="current-password" required value={current} onChange={e => setCurrent(e.target.value)} /></Field>
      <Field label="New password" hint={`At least ${me.minLength} characters${me.complexity ? ', with three of: lower case, upper case, digits, symbols' : ''}.`}>
        <input type="password" autoComplete="new-password" required minLength={me.minLength} value={password} onChange={e => setPassword(e.target.value)} />
      </Field>
      <Field label="Confirm new password" hint={again && again !== password ? 'The passwords do not match.' : undefined}>
        <input type="password" autoComplete="new-password" required value={again} onChange={e => setAgain(e.target.value)} />
      </Field>
      <button className="btn primary" disabled={!current || password.length < me.minLength || password !== again}><KeyRound size={16} />Change password</button>
    </form>
  );
}

export function Account() {
  const me = useMe();
  const toast = useToast();
  const storage = useLoad(() => api<MyFolder[]>('GET', '/storage'), []).data;
  const drives = [['Personal folder', 'home'], ['Group folders', 'groups'], ['Shared with me', 'users']];
  return (
    <div className="page narrow">
      <header className="page-head"><div><div className="crumbs"><span>{me.uid}@{me.domain}</span></div><h1>Your account</h1></div></header>
      <section className="card pad">
        <h2>Network drives</h2>
        <p className="muted">Use these addresses in File Explorer (“Map network drive”) with your user name and password.</p>
        <ul className="drives">
          {drives.map(([label, share]) => {
            const path = `\\\\${me.server}\\${share}`;
            return <li key={share}><span>{label}</span><code>{path}</code><button className="icon-btn" aria-label={`Copy ${label} address`} onClick={() => navigator.clipboard.writeText(path).then(() => toast('Copied'))}><Copy size={15} /></button></li>;
          })}
        </ul>
      </section>
      {!!storage?.length && <section className="card pad">
        <h2>Storage</h2>
        <ul className="drives">{storage.map(f => <li key={f.path}><span>{f.path.startsWith('homes/') ? 'Personal folder' : f.path.slice('groups/'.length)}</span><div className="grow"><Usage {...f} /></div></li>)}</ul>
      </section>}
      <section className="card pad">
        <h2>Password</h2>
        {me.cannotChange ? <p className="muted">Your administrator manages this password.</p> : <PasswordForm />}
      </section>
      <section className="card pad">
        <h2>Two-step sign-in</h2>
        <TwoFactor />
      </section>
    </div>
  );
}

/** Shown instead of the app until a required password change is done. */
export function MustChange({ onDone, onSignOut }: { onDone: () => void; onSignOut: () => void }) {
  return (
    <div className="center">
      <section className="card pad">
        <h2>Choose a new password</h2>
        <p className="muted">You need to change your password before you can continue.</p>
        <PasswordForm onDone={onDone} />
        <button className="btn ghost" onClick={onSignOut}>Sign out</button>
      </section>
    </div>
  );
}
