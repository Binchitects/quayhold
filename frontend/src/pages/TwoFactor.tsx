import { useState, type FormEvent } from 'react';
import { ShieldCheck, ShieldOff } from 'lucide-react';
import { api } from '../api';
import { date } from '../format';
import { Field, useAction, useLoad } from '../ui';

type Status = { enabled: boolean; since: number | null; recoveryLeft: number | null; required: boolean };
type Setup = { secret: string; qr: string };

/** Turning two-step sign-in on and off. `onDone` runs once it is on and the codes have been kept. */
export function TwoFactor({ onDone }: { onDone?: () => void }) {
  const { data, reload } = useLoad(() => api<Status>('GET', '/me/two-factor'), []);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<Setup>();
  const [codes, setCodes] = useState<string[]>();
  const run = useAction();
  if (!data) return null;

  const start = (e: FormEvent) => { e.preventDefault(); run(async () => { setSetup(await api<Setup>('POST', '/me/two-factor/start', { password })); setPassword(''); }); };
  const confirm = (e: FormEvent) => { e.preventDefault(); run(async () => { setCodes((await api<{ recoveryCodes: string[] }>('POST', '/me/two-factor/confirm', { code })).recoveryCodes); setSetup(undefined); setCode(''); }, 'Two-step sign-in is on'); };
  const off = (e: FormEvent) => { e.preventDefault(); run(() => api('DELETE', '/me/two-factor', { password }), 'Two-step sign-in is off').then(ok => { if (ok) { setPassword(''); reload(); } }); };

  if (codes) return (
    <div className="stack">
      <p><strong>Save these recovery codes now.</strong> Each one signs you in once if you lose your phone. They are not shown again.</p>
      <ul className="codes">{codes.map(c => <li key={c}><code>{c}</code></li>)}</ul>
      <button className="btn primary" onClick={() => { setCodes(undefined); reload(); onDone?.(); }}>I have saved them</button>
    </div>
  );
  if (setup) return (
    <form className="stack" onSubmit={confirm}>
      <p className="muted">Scan this with an authenticator app, or type the key into it.</p>
      <img className="qr" alt="QR code for your authenticator app" src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(setup.qr)}`} />
      <p><code>{setup.secret.match(/.{1,4}/g)?.join(' ')}</code></p>
      <Field label="Code shown by the app"><input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus required /></Field>
      <button className="btn primary" disabled={!code}><ShieldCheck size={16} />Turn on</button>
    </form>
  );
  return (
    <form className="stack" onSubmit={data.enabled ? off : start}>
      <p className="muted">{data.enabled
        ? `On since ${date(data.since!)}, with ${data.recoveryLeft} recovery codes left.`
        : 'Ask for a code from your phone as well as your password when you sign in to the web. Network drives use the password alone.'}</p>
      {data.enabled && data.required
        ? <p className="muted">Your administrator requires it, so it cannot be turned off.</p>
        : <>
          <Field label="Your password"><input type="password" autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)} /></Field>
          <button className={data.enabled ? 'btn' : 'btn primary'} disabled={!password}>{data.enabled ? <><ShieldOff size={16} />Turn off</> : <><ShieldCheck size={16} />Set up</>}</button>
        </>}
    </form>
  );
}

/** Shown instead of the app while the policy requires two-step sign-in and it is not set up. */
export function MustEnrol({ onDone, onSignOut }: { onDone: () => void; onSignOut: () => void }) {
  return (
    <div className="center">
      <section className="card pad">
        <h2>Set up two-step sign-in</h2>
        <TwoFactor onDone={onDone} />
        <button className="btn ghost" onClick={onSignOut}>Sign out</button>
      </section>
    </div>
  );
}
