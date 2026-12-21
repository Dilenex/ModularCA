import React from 'react';
import { useScope } from '../context/ScopeContext';
import { ALL_SCOPE, caScope, scopeCaOptionLabel, scopeCaState, scopeLabel, soleScopeCa, type Scope } from '../scope';
import { PORTAL } from '../portal';

/**
 * The scope control in the top bar: one select, space and CA together.
 *
 * Options are grouped by space: each group offers the whole space ("all CAs") and then each
 * CA in it; above the groups, "All CAs" for system-scoped callers; below them, "Instance"
 * with the instance's own CAs (no space: the system signing CA, SSH CAs). When the caller
 * administers only one space the group heading still names it, so the value reads as "where
 * am I" at a glance. A CA is shown by its display name, never its internal label. Someone who can
 * see exactly one CA has nothing to choose: the control is then that CA's name as plain text,
 * and the scope itself is whatever it was. A CA that is disabled, or not issuing, says so after
 * its name ("· Disabled", "· Not issuing"), muted, and stays selectable. Only the console has a scope; the self-service portal
 * is its own view, reached through the portal switch beside this control.
 */
const ALL_VALUE = 'all';
const spaceValue = (id: string) => `space:${id}`;
const caValue = (id: string) => `ca:${id}`;

const ScopeSwitcher: React.FC = () => {
    const { scope, setScope, cas, spaces, canScopeToAll } = useScope();

    if (PORTAL !== 'admin') return null;
    if (cas.length === 0 && spaces.length === 0 && !canScopeToAll) return null;
    const instance = cas.filter(c => c.spaceId == null);
    const sole = soleScopeCa(cas, spaces, canScopeToAll);

    const value = scope.kind === 'ca' ? caValue(scope.caId)
        : scope.kind === 'space' ? spaceValue(scope.spaceId)
        : ALL_VALUE;

    const go = (next: Scope) => setScope(next);

    const choose = (raw: string) => {
        if (raw === ALL_VALUE) { go(ALL_SCOPE); return; }
        if (raw.startsWith('space:')) {
            const t = spaces.find(x => x.id === raw.slice('space:'.length));
            if (t) go({ kind: 'space', spaceId: t.id, slug: t.slug, name: t.name });
            return;
        }
        if (raw.startsWith('ca:')) {
            const ca = cas.find(c => c.id === raw.slice(3));
            if (ca) go(caScope(ca));
        }
    };

    if (sole) {
        const name = scopeCaOptionLabel(null, sole);
        const muted = scopeCaState(sole) !== null;
        return (
            <span className="flex items-center gap-1.5 text-xs text-ink-muted min-w-0 max-lg:flex-1" title={`Scope: ${name}`}>
                <span className="hidden md:inline label-caps">Scope</span>
                <span data-scope-sole className={`min-w-0 truncate font-medium ${muted ? 'text-ink-muted' : 'text-ink'}`}>{name}</span>
            </span>
        );
    }

    return (
        <label className="flex items-center gap-1.5 text-xs text-ink-muted min-w-0 max-lg:flex-1" title={`Scope: ${scopeLabel(scope)}`}>
            <span className="hidden md:inline label-caps">Scope</span>
            <select
                id="scope-switcher"
                aria-label="Scope"
                value={value}
                onChange={(e) => choose(e.target.value)}
                className="max-w-[16rem] max-lg:max-w-none max-lg:w-full min-w-0 px-2 py-1 text-xs font-medium rounded bg-raised border border-line-strong text-ink hover:bg-hover focus:outline-none focus:border-accent focus:ring-1 focus:ring-accent"
            >
                {canScopeToAll && <option value={ALL_VALUE}>All CAs</option>}
                {spaces.map(t => (
                    <optgroup key={t.id} label={t.name}>
                        <option value={spaceValue(t.id)}>{t.name} · all CAs</option>
                        {cas.filter(c => c.spaceId === t.id).map(ca => (
                            <option key={ca.id} value={caValue(ca.id)} className={scopeCaState(ca) ? 'text-ink-muted' : undefined}>{scopeCaOptionLabel(t.name, ca)}</option>
                        ))}
                    </optgroup>
                ))}
                {instance.length > 0 && (
                    <optgroup label="Instance">
                        {instance.map(ca => (
                            <option key={ca.id} value={caValue(ca.id)} className={scopeCaState(ca) ? 'text-ink-muted' : undefined}>{scopeCaOptionLabel('Instance', ca)}</option>
                        ))}
                    </optgroup>
                )}
            </select>
        </label>
    );
};

export default ScopeSwitcher;
