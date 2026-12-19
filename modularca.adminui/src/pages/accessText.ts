import type { AccessScopeDto, CapabilityHoldingDto, CapabilitySourceDto } from '@shared/generated';
import { EVERY_CA, everyCaIn, oneCaText } from './groupScope';

/**
 * How the Users, Groups and Roles pages word access: where something applies, where a capability
 * comes from, the capabilities by area, a role's short summary and what a group template gives at
 * the scope it is made for. The server decides what anyone holds (the `.../access` reads and the
 * role capability catalog); this only puts it into words. No React, so the web tests cover it.
 */

/** One capability as `GET /api/v1/admin/roles/capability-catalog` describes it. */
export interface CapabilityEntry {
    capability: string;
    area: string;
    label: string;
    belowInstance?: string | null;
    unchecked: boolean;
    limitable: boolean;
}

/** The catalog the role pages read. */
export interface CapabilityCatalog {
    areas: string[];
    capabilities: CapabilityEntry[];
    limitResourceTypes: string[];
}

/** Where something applies, in words: "Every CA", "Every CA in Space A", "Web Issuing CA (Space A)". */
export function scopeText(scope: AccessScopeDto | null | undefined): string {
    switch (scope?.kind) {
        case 'instance': return EVERY_CA;
        case 'space': return everyCaIn(scope.spaceName || 'one space');
        case 'ca': return oneCaText(scope.certificateAuthorityName || 'One CA', scope.spaceName);
        default: return 'Nowhere: the group has no CA, no space and is not a system group';
    }
}

/** What a group belongs to, inside a sentence: "the instance", "the space Acme", "the CA Web Issuing CA". */
export function belongsToText(scope: AccessScopeDto | null | undefined): string {
    switch (scope?.kind) {
        case 'instance': return 'the instance';
        case 'space': return scope.spaceName ? `the space ${scope.spaceName}` : 'a space';
        case 'ca': return scope.certificateAuthorityName ? `the CA ${scope.certificateAuthorityName}` : 'one CA';
        default: return 'no CA and no space';
    }
}

/** A capability list's frame and rows: packed left, each source right after the text it explains. */
export const CAPABILITY_LIST_CLASS = 'divide-y divide-line border border-line rounded bg-ground max-w-3xl';
export const CAPABILITY_ROW_CLASS = 'px-3 py-1.5 grid grid-cols-1 md:grid-cols-[minmax(0,22rem)_minmax(0,1fr)] gap-x-4 text-sm';

/** What the role page says beside a capability no endpoint checks yet; the account and group pages leave it out. */
export const NOT_ENFORCED_TEXT = 'Not enforced yet';

/** How many capabilities a group's list holds, for its collapsed heading: "12 capabilities", or "Everything". */
export function capabilityCountText(count: number, everything = false): string {
    if (everything) return 'Everything';
    return `${count} ${count === 1 ? 'capability' : 'capabilities'}`;
}

/** The profile kinds a role capability may be limited to, in words. */
export const PROFILE_KIND_TEXT: Readonly<Record<string, string>> = {
    CertProfile: 'certificate profile',
    SigningProfile: 'signing profile',
    RequestProfile: 'request profile',
};

/** The profile a limited source names: "certificate profile web", or the kind alone when the name is not given. */
export function limitText(source: Pick<CapabilitySourceDto, 'resourceType' | 'resourceName'>): string | null {
    if (!source.resourceType) return null;
    const kind = PROFILE_KIND_TEXT[source.resourceType] ?? source.resourceType;
    return source.resourceName ? `${kind} ${source.resourceName}` : `one ${kind}`;
}

/** Where one capability comes from, in words. */
export function sourceText(source: CapabilitySourceDto): string {
    const base = (() => {
        switch (source.kind) {
            case 'base-role': return `Base role ${source.roleName ?? ''}`.trim();
            case 'role': return `Role ${source.roleName ?? ''}`.trim();
            case 'group-grant': return 'Granted to the group';
            case 'user-role': return `Role ${source.roleName ?? ''}, assigned directly`.replace(' ,', ',');
            case 'user-grant': return 'Granted directly';
            default: return source.kind;
        }
    })();
    const limit = limitText(source);
    return limit ? `${base}, for ${limit} only` : base;
}

/** Holdings by area, in the order the server lists them (the catalog's), areas in first-seen order. */
export function holdingsByArea(holdings: readonly CapabilityHoldingDto[]): Array<{ area: string; holdings: CapabilityHoldingDto[] }> {
    const out: Array<{ area: string; holdings: CapabilityHoldingDto[] }> = [];
    for (const h of holdings) {
        let section = out.find((s) => s.area === h.area);
        if (!section) { section = { area: h.area, holdings: [] }; out.push(section); }
        section.holdings.push(h);
    }
    return out;
}

/**
 * A role's capabilities as a short summary: "Everything" when it holds every capability, "None"
 * when it holds none, else the areas it touches with how many of each area's capabilities it has
 * where that is not all of them: "Certificates (2 of 5), Audit".
 */
export function roleSummary(capabilityNames: readonly string[], catalog: readonly CapabilityEntry[]): string {
    const held = new Set(capabilityNames);
    if (held.size === 0) return 'None';
    if (catalog.length > 0 && catalog.every((c) => held.has(c.capability))) return 'Everything';
    const areas: string[] = [];
    for (const c of catalog) if (!areas.includes(c.area)) areas.push(c.area);
    const parts = areas
        .map((area) => {
            const inArea = catalog.filter((c) => c.area === area);
            const n = inArea.filter((c) => held.has(c.capability)).length;
            return n === 0 ? null : n === inArea.length ? area : `${area} (${n} of ${inArea.length})`;
        })
        .filter((p): p is string => p != null);
    const unknown = [...held].filter((c) => !catalog.some((e) => e.capability === c)).length;
    if (unknown > 0) parts.push(`${unknown} other`);
    return parts.join(', ');
}

/** The capabilities by area, as the role editor lists them for choosing. */
export function catalogByArea(catalog: CapabilityCatalog | null): Array<{ area: string; entries: CapabilityEntry[] }> {
    if (!catalog) return [];
    const areas = catalog.areas.length > 0 ? catalog.areas : [...new Set(catalog.capabilities.map((c) => c.area))];
    return areas
        .map((area) => ({ area, entries: catalog.capabilities.filter((c) => c.area === area) }))
        .filter((s) => s.entries.length > 0);
}

/** Where a new group would apply: the scope its form names. */
export type TemplateScope = 'instance' | 'space' | 'ca';

/** The four group templates, least to most privileged, then none. */
export const GROUP_TEMPLATES: ReadonlyArray<{ value: string; label: string }> = [
    { value: 'Requester', label: 'Requester' },
    { value: 'Auditor', label: 'Auditor' },
    { value: 'Operator', label: 'Operator' },
    { value: 'Administrator', label: 'Administrator' },
    { value: '', label: 'No base role' },
];

/**
 * What a template, the group's base role, gives its members at the scope the group is made
 * for. An Administrator group of one CA or space holds every capability there, administers the
 * accounts and groups that lie wholly inside it and approves its account changes, but nothing
 * instance-wide: settings, spaces, roles and backups need a system group.
 */
export function templateDescription(template: string | null, scope: TemplateScope): string {
    const where = scope === 'instance' ? 'on every CA' : scope === 'space' ? 'on every CA of the space' : 'on this CA';
    switch (template) {
        case 'Requester': return `Request certificates and see them, ${where}.`;
        case 'Auditor': return `See certificates, profiles, users and groups, and read the audit log, ${where}.`;
        case 'Operator': return scope === 'ca'
            ? `Run the CA day to day ${where}: approve, issue, revoke and reissue certificates and manage enrollment credentials. No CA settings, ceremonies, users or groups.`
            : `Run the CAs day to day ${where}: approve, issue, revoke and reissue certificates, manage enrollment credentials, and approve key ceremonies others start. No CA settings, users or groups.`;
        case 'Administrator': return scope === 'instance'
            ? 'Administer the whole instance: every capability on every CA, plus settings, spaces, roles and backups.'
            : `Every capability ${where}, including the members of its groups and the accounts that belong only to it, and approving its account changes. Nothing instance-wide: no settings, spaces, roles or backups.`;
        default: return 'Holds nothing until a role is given to the group.';
    }
}

/** The label of a template as the pages show it: the base role's name, or "None". */
export function baseRoleLabel(template: string | null | undefined): string {
    return template || 'None';
}
