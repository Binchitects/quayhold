import type { Except } from './types';
import { CheckBox } from './ui';

export const NOBODY: Except = { include: [], users: [], groups: [] };
export const chosen = (e: Except) => e.users.length + e.groups.length > 0 || e.include.length > 1;

/** Who a group made by rule takes in and leaves out. */
export function ExceptPicker({ people, groups, value, onChange }: {
  people: { uid: string; name: string }[]; groups: string[]; value: Except; onChange: (v: Except) => void;
}) {
  const toggle = (kind: keyof Except, name: string, on: boolean) =>
    onChange({ ...value, [kind]: on ? [...value[kind], name] : value[kind].filter(x => x !== name) });
  return (<>
    <fieldset className="picker">
      <legend>Members of (none ticked: everyone)</legend>
      {groups.map(g => <CheckBox key={g} label={g} checked={value.include.includes(g)} onChange={on => toggle('include', g, on)} />)}
    </fieldset>
    <fieldset className="picker">
      <legend>Except</legend>
      {groups.map(g => <CheckBox key={`g:${g}`} label={`${g} (group)`} checked={value.groups.includes(g)} onChange={on => toggle('groups', g, on)} />)}
      {people.map(p => <CheckBox key={`u:${p.uid}`} label={`${p.name} (${p.uid})`} checked={value.users.includes(p.uid)} onChange={on => toggle('users', p.uid, on)} />)}
    </fieldset>
  </>);
}
