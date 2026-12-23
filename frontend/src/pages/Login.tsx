import { useState, type FormEvent } from 'react';
import { ArrowRight, FolderClosed, KeyRound, ShieldCheck, Wifi } from 'lucide-react';
import { api, ApiError } from '../api';
import { Field } from '../ui';

export function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [code, setCode] = useState<string>();
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError('');
    try { await api('POST', '/login', { username, password, code }); onSignedIn(); }
    catch (err) {
      // Asking for the code for the first time is not a mistake worth an error message.
      const need = err instanceof ApiError && err.needCode;
      if (need && code === undefined) setCode('');
      else { setError((err as Error).message); if (need) setCode(''); }
    }
    finally { setBusy(false); }
  }
  return (
    <div className="login">
      <section className="login-art">
        <div className="brand"><span><FolderClosed size={17} /></span>Quay<em>hold</em></div>
        <div>
          <h1>Your files,<br />kept at home.</h1>
          <p>A private file and directory server. Nothing leaves your network.</p>
          <ul>
            <li><ShieldCheck size={18} />Encrypted everywhere</li>
            <li><Wifi size={18} />Works without the internet</li>
            <li><KeyRound size={18} />One account for web and network drives</li>
          </ul>
        </div>
        <small>Private server</small>
      </section>
      <section className="login-form">
        <form onSubmit={submit}>
          <h2>Welcome back</h2>
          <p>Sign in with your network account.</p>
          {error && <div className="alert" role="alert">{error}</div>}
          <Field label="User name"><input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" autoFocus required /></Field>
          <Field label="Password"><input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></Field>
          {code !== undefined && <Field label="Sign-in code" hint="From your authenticator app, or one of your recovery codes."><input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus required /></Field>}
          <button className="btn primary wide" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}<ArrowRight size={17} /></button>
          <p className="fine">Forgot your password? Ask your administrator to reset it.</p>
        </form>
      </section>
    </div>
  );
}
