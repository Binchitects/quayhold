import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { AlertCircle, Check, CheckCircle2, X } from 'lucide-react';
import { initials } from './format';

/* ---------- toasts ---------- */
type Toast = { id: number; text: string; bad: boolean };
const ToastContext = createContext<(text: string, bad?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function Toasts({ children }: { children: ReactNode }) {
  const [list, setList] = useState<Toast[]>([]);
  const push = useCallback((text: string, bad = false) => {
    const id = Date.now() + Math.random();
    setList(l => [...l, { id, text, bad }]);
    setTimeout(() => setList(l => l.filter(t => t.id !== id)), bad ? 7000 : 3500);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="toasts" aria-live="polite">
        {list.map(t => (
          <div key={t.id} className={t.bad ? 'toast bad' : 'toast'}>
            {t.bad ? <AlertCircle size={18} /> : <CheckCircle2 size={18} />}{t.text}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/** Runs an action, reporting failure (and optionally success) as a toast. */
export function useAction() {
  const toast = useToast();
  return useCallback(async (action: () => Promise<unknown>, done?: string) => {
    try {
      await action();
      if (done) toast(done);
      return true;
    } catch (e) {
      toast(e instanceof Error ? e.message : 'Something went wrong.', true);
      return false;
    }
  }, [toast]);
}

/* ---------- data loading ---------- */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const key = JSON.stringify(deps);
  const last = useRef(key);
  useEffect(() => {
    let live = true;
    if (last.current !== key) { setData(undefined); last.current = key; }
    load().then(d => { if (live) { setData(d); setError(''); } }, e => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [key, tick]); // eslint-disable-line react-hooks/exhaustive-deps
  return { data, error, reload: () => setTick(t => t + 1) };
}

export const Loading = ({ error }: { error?: string }) =>
  error ? <div className="empty"><AlertCircle size={28} /><p>{error}</p></div>
    : <div className="skeleton" aria-busy="true"><i /><i /><i /><i /></div>;

export function Empty({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return <div className="empty">{icon}<h3>{title}</h3>{children && <p>{children}</p>}</div>;
}

export const Avatar = ({ name, size = 34 }: { name: string; size?: number }) =>
  <span className="avatar" style={{ width: size, height: size, fontSize: size * 0.36 }} aria-hidden>{initials(name)}</span>;

/* ---------- dialog ---------- */
export function Dialog({ title, subtitle, icon, onClose, footer, children, width = 560 }: {
  title: string; subtitle?: string; icon?: ReactNode; onClose: () => void; footer?: ReactNode; children: ReactNode; width?: number;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const d = ref.current!;
    if (!d.open) d.showModal();
    return () => d.close();
  }, []);
  return createPortal(
    <dialog ref={ref} className="dialog" style={{ width }} onCancel={e => { e.preventDefault(); onClose(); }}>
      <header>
        {icon && <span className="dialog-icon">{icon}</span>}
        <div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>
        <button className="icon-btn" onClick={onClose} aria-label="Close"><X size={18} /></button>
      </header>
      <div className="dialog-body">{children}</div>
      {footer && <footer>{footer}</footer>}
    </dialog>,
    document.body,
  );
}

export function Confirm({ title, message, action, danger, onClose, onConfirm }: {
  title: string; message: ReactNode; action: string; danger?: boolean; onClose: () => void; onConfirm: () => void;
}) {
  return (
    <Dialog title={title} onClose={onClose} width={440} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className={danger ? 'btn danger' : 'btn primary'} onClick={() => { onConfirm(); onClose(); }}>{action}</button>
    </>}>
      <p>{message}</p>
    </Dialog>
  );
}

export function Tabs({ tabs, value, onChange }: { tabs: string[]; value: string; onChange: (t: string) => void }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(t => <button key={t} role="tab" aria-selected={t === value} onClick={() => onChange(t)}>{t}</button>)}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>;
}

export function CheckBox({ label, checked, onChange, disabled, hint }: {
  label: string; checked: boolean; onChange?: (v: boolean) => void; disabled?: boolean; hint?: string;
}) {
  return (
    <label className={disabled ? 'check disabled' : 'check'}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={e => onChange?.(e.target.checked)} />
      <span className="box" aria-hidden><Check size={13} strokeWidth={3} /></span>
      <span>{label}{hint && <small>{hint}</small>}</span>
    </label>
  );
}

/* ---------- context menu ---------- */
export type MenuItem = { label: string; icon?: ReactNode; onClick: () => void; danger?: boolean } | 'sep';
export type MenuState = { x: number; y: number; items: MenuItem[] } | null;

export function ContextMenu({ menu, onClose }: { menu: MenuState; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: 0, top: 0 });
  useLayoutEffect(() => {
    if (!menu || !ref.current) return;
    const r = ref.current.getBoundingClientRect();
    setPos({ left: Math.min(menu.x, innerWidth - r.width - 8), top: Math.min(menu.y, innerHeight - r.height - 8) });
    ref.current.querySelector('button')?.focus();
  }, [menu]);
  useEffect(() => {
    if (!menu) return;
    const close = (e: Event) => { if (!ref.current?.contains(e.target as Node)) onClose(); };
    const key = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    addEventListener('pointerdown', close); addEventListener('keydown', key); addEventListener('resize', onClose);
    return () => { removeEventListener('pointerdown', close); removeEventListener('keydown', key); removeEventListener('resize', onClose); };
  }, [menu, onClose]);
  if (!menu) return null;
  return (
    <div ref={ref} className="menu" role="menu" style={pos}>
      {menu.items.map((item, i) => item === 'sep' ? <hr key={i} /> : (
        <button key={i} role="menuitem" className={item.danger ? 'danger' : ''} onClick={() => { onClose(); item.onClick(); }}>
          {item.icon}{item.label}
        </button>
      ))}
    </div>
  );
}
