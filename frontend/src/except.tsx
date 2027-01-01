import type { Except } from './types';
import { CheckBox } from './ui';

export const NOBODY: Except = { users: [], groups: [] };
export const chosen = (e: Except) => e.users.length + e.groups.length > 0;

/** Who an automatic "everyone except …" group leaves out. */
export function ExceptPicker({ people, groups, value, onChange }: {
  people: { uid: string; name: string }[]; groups: string[]; value: Except; onChange: (v: Except) => void;
}) {
  const toggle = (kind: keyof Except, name: string, on: boolean) =>
    onChange({ ...value, [kind]: on ? [...value[kind], name] : value[kind].filter(x => x !== name) });
  return (
    <fieldset className="picker">
      <legend>Leave out</legend>
      {groups.map(g => <CheckBox key={`g:${g}`} label={`${g} (group)`} checked={value.groups.includes(g)} onChange={on => toggle('groups', g, on)} />)}
      {people.map(p => <CheckBox key={`u:${p.uid}`} label={`${p.name} (${p.uid})`} checked={value.users.includes(p.uid)} onChange={on => toggle('users', p.uid, on)} />)}
    </fieldset>
  );
}
