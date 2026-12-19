import type { CapabilityCatalog, CapabilityEntry } from './accessText';

/**
 * The role editor's model: a role's capability bindings as held everywhere the role applies or
 * limited to one profile, which limits the server reads, and the body a save sends. No React, so
 * the web tests cover it.
 */

/** One binding as the role read returns it and the update takes it. */
export interface RoleBinding {
    capability: string;
    resourceType?: string | null;
    resourceId?: string | null;
}

/** A binding's identity, for comparing sets. */
export const bindingKey = (b: RoleBinding): string => `${b.capability}|${b.resourceType ?? ''}|${b.resourceId ?? ''}`;

/** The capabilities the role holds wherever it applies (no limit). */
export function unlimited(bindings: readonly RoleBinding[]): Set<string> {
    return new Set(bindings.filter((b) => !b.resourceType && !b.resourceId).map((b) => b.capability));
}

/** The bindings limited to a resource. */
export const limited = (bindings: readonly RoleBinding[]): RoleBinding[] => bindings.filter((b) => !!b.resourceType || !!b.resourceId);

/**
 * Whether the server reads a limited binding: a capability the catalog marks limitable, on one of
 * the profile kinds it names, with an id. Any other limit was saved before the check and grants
 * nothing; the editor shows it so it can be removed.
 */
export function limitIsRead(b: RoleBinding, catalog: CapabilityCatalog | null): boolean {
    if (!b.resourceType || !b.resourceId) return false;
    const entry = catalog?.capabilities.find((c) => c.capability === b.capability);
    return !!entry?.limitable && !!catalog?.limitResourceTypes.includes(b.resourceType);
}

/** `bindings` with the capability held everywhere switched to `on`, keeping every limited binding. */
export function setUnlimited(bindings: readonly RoleBinding[], capability: string, on: boolean): RoleBinding[] {
    const rest = bindings.filter((b) => !(b.capability === capability && !b.resourceType && !b.resourceId));
    return on ? [...rest, { capability }] : rest;
}

/** `bindings` with a limited binding added once. */
export function addLimited(bindings: readonly RoleBinding[], b: RoleBinding): RoleBinding[] {
    return bindings.some((x) => bindingKey(x) === bindingKey(b)) ? [...bindings] : [...bindings, b];
}

/** `bindings` without `b`. */
export const removeBinding = (bindings: readonly RoleBinding[], b: RoleBinding): RoleBinding[] =>
    bindings.filter((x) => bindingKey(x) !== bindingKey(b));

/** Whether two binding sets differ. */
export function bindingsDiffer(a: readonly RoleBinding[], b: readonly RoleBinding[]): boolean {
    const ka = new Set(a.map(bindingKey)), kb = new Set(b.map(bindingKey));
    return ka.size !== kb.size || [...ka].some((k) => !kb.has(k));
}

/** The capabilities a binding may be limited to a profile for. */
export const limitableEntries = (catalog: CapabilityCatalog | null): CapabilityEntry[] =>
    (catalog?.capabilities ?? []).filter((c) => c.limitable);

/** The update body's capability list. */
export const bindingsBody = (bindings: readonly RoleBinding[]) =>
    bindings.map((b) => ({ capability: b.capability, resourceType: b.resourceType || undefined, resourceId: b.resourceId || undefined }));

/** Who holds a role, in words: "3 groups, 1 user directly", or "Nobody". */
export function holdersText(groupCount: number, userCount: number): string {
    const parts = [
        groupCount ? `${groupCount} group${groupCount === 1 ? '' : 's'}` : '',
        userCount ? `${userCount} user${userCount === 1 ? '' : 's'} directly` : '',
    ].filter(Boolean);
    return parts.length ? parts.join(', ') : 'Nobody';
}

/** What deleting roles takes away, for the confirmation. */
export function deleteRolesText(rows: ReadonlyArray<{ name: string; isBuiltIn: boolean; groupCount?: number; userCount?: number }>): string {
    const deletable = rows.filter((r) => !r.isBuiltIn);
    const groups = deletable.reduce((n, r) => n + (r.groupCount ?? 0), 0);
    const users = deletable.reduce((n, r) => n + (r.userCount ?? 0), 0);
    const skipped = rows.length - deletable.length;
    const what = deletable.length === 1 ? `the role ${deletable[0].name}` : `${deletable.length} roles`;
    const one = deletable.length === 1;
    const held = groups + users > 0
        ? ` ${one ? 'It is' : 'They are'} held by ${holdersText(groups, users)}; they lose what ${one ? 'it gives' : 'the roles give'}.`
        : ` Nobody holds ${one ? 'it' : 'them'}.`;
    return `Delete ${what}?${held}${skipped ? ` ${skipped} built-in role${skipped === 1 ? ' is' : 's are'} skipped.` : ''} This cannot be undone.`;
}
