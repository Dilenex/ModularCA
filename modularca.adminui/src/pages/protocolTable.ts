/**
 * The table on the Protocol Configuration page: one row per CA, one column per protocol, and in
 * each cell whether the CA runs it. A cell opens that protocol's settings for the CA.
 *
 * No React and no DOM here, so it can be tested; ProtocolConfig.tsx draws from it.
 *
 * Where the facts come from. The authority hierarchy the page already loads carries every CA's
 * protocol rows, so the table costs no request per CA. The server leaves out the rows of a
 * protocol that is switched off instance-wide (AdminCaController.GetHierarchy and
 * AdminProtocolConfigController.GetByCa both do), and the page shows no column for such a
 * protocol. Each row carries `advisories`, the server's reasons the protocol cannot serve a
 * request on that CA (ProtocolRunnability.Blockers, the rule System Health and the endpoints'
 * refusals share); an enabled row with any cannot run.
 */
import { PQC_ONLY_MSAE_ADVISORY, heldWords } from './protocolAdvisories';

/** The protocols with a per-CA configuration, in the order the page lists them. */
export const PROTOCOLS: readonly string[] = ['EST', 'SCEP', 'CMP', 'ACME', 'OCSP', 'MSAE'];

/** A reason the server gives for a protocol that cannot serve a request on a CA. */
export interface RowBlocker {
    reason: string;
    message: string;
}

/** One protocol row of a CA, as the hierarchy and the per-CA configuration endpoint report it. */
export interface ProtocolRow {
    protocol: string;
    enabled: boolean;
    /** Why it cannot serve a request on the CA; absent when nothing is known to stop it. */
    blockers?: RowBlocker[];
    /** The request profile that holds its requests; null for none, undefined when the feed does not say. */
    requestProfileId?: string | null;
}

/** A CA as the table needs it. */
export interface TableCa {
    id: string;
    name: string;
    /** Null for a CA that belongs to no space. */
    spaceId: string | null;
    spaceName: string;
    rows: ProtocolRow[];
}

/** What a cell says: the protocol is on and can run, it is off (or has no configuration), or it is on and cannot run. */
export type CellState = 'on' | 'off' | 'cannotRun';

/** The words of a cell. */
export const CELL_WORDS: Record<CellState, string> = { on: 'On', off: 'Off', cannotRun: 'Cannot run' };

/** Whether a protocol issues certificates, and so takes profiles. OCSP issues none. */
export const takesProfiles = (protocol: string): boolean => protocol.toUpperCase() !== 'OCSP';

/** The id the page uses for a CA of the hierarchy. */
export const caIdOf = (ca: any): string => String(ca?.id || ca?.certificateId || ca?.name || '');

/** Leaves out the System Signing CA, which never serves a protocol, keeping its children. */
export function flattenCas(cas: any[]): any[] {
    const result: any[] = [];
    for (const ca of cas || []) {
        if ((ca?.label || '').toLowerCase() !== 'system-signing-ca') result.push(ca);
        if (Array.isArray(ca?.children) && ca.children.length > 0) result.push(...flattenCas(ca.children));
    }
    return result;
}

/**
 * A CA of the hierarchy as the table needs it. `fresh` is the rows the per-CA endpoint returned
 * since the hierarchy was loaded (after a save, say); they win over the hierarchy's own.
 */
export function toTableCa(ca: any, fresh?: any[] | null): TableCa {
    const source: any[] = Array.isArray(fresh) ? fresh : Array.isArray(ca?.protocolConfigs) ? ca.protocolConfigs : [];
    return {
        id: caIdOf(ca),
        name: String(ca?.name || ca?.certificate?.subjectDN || ca?.subjectDN || ca?.label || caIdOf(ca)),
        spaceId: ca?.spaceId ? String(ca.spaceId) : null,
        spaceName: String(ca?.spaceName || ''),
        rows: source
            .filter((row) => row && typeof row.protocol === 'string')
            .map((row) => {
                const blockers: RowBlocker[] = Array.isArray(row.advisories)
                    ? row.advisories.filter((a: any) => a && typeof a.reason === 'string' && typeof a.message === 'string' && a.reason !== PQC_ONLY_MSAE_ADVISORY)
                        .map((a: any) => ({ reason: a.reason, message: a.message }))
                    : [];
                return {
                    protocol: row.protocol.toUpperCase(),
                    enabled: row.enabled === true,
                    ...(blockers.length > 0 ? { blockers } : {}),
                    ...(row.requestProfileId !== undefined ? { requestProfileId: row.requestProfileId ? String(row.requestProfileId) : null } : {}),
                };
            }),
    };
}

/** The row of one protocol, or null when the CA has no configuration for it. */
export function rowOf(ca: TableCa, protocol: string): ProtocolRow | null {
    return ca.rows.find((r) => r.protocol.toUpperCase() === protocol.toUpperCase()) ?? null;
}

/** The state of one cell. A protocol with no configuration on the CA is off. */
export function cellState(ca: TableCa, protocol: string): CellState {
    const row = rowOf(ca, protocol);
    if (!row?.enabled) return 'off';
    return (row.blockers?.length ?? 0) > 0 ? 'cannotRun' : 'on';
}

/** The words of one cell: a protocol held only because its CA is not issuing says Not issuing. */
export function cellWords(ca: TableCa, protocol: string): string {
    const state = cellState(ca, protocol);
    return state === 'cannotRun' ? heldWords(rowOf(ca, protocol)?.blockers) : CELL_WORDS[state];
}

/**
 * Whether an enabled protocol issues with no request profile, so it takes the names its clients
 * ask for without name rules or approval. Only when the feed says so: a row that does not carry
 * the field is not marked.
 */
export function lacksRequestProfile(row: ProtocolRow | null): boolean {
    return !!row && row.enabled && takesProfiles(row.protocol) && row.requestProfileId === null;
}

/** What a cell's button says to a screen reader, and shows when hovered. */
export function cellLabel(ca: TableCa, protocol: string): string {
    const state = cellState(ca, protocol);
    const row = rowOf(ca, protocol);
    const blocker = state === 'cannotRun' && row?.blockers?.[0] ? ` ${row.blockers[0].message}` : '';
    const lacks = lacksRequestProfile(row) ? ' No request profile.' : '';
    return `${protocol} on ${ca.name}: ${cellWords(ca, protocol)}.${blocker}${lacks} Opens its settings.`;
}

/** The protocols that get a column: those switched on instance-wide. A list that could not be read (null) hides nothing. */
export function visibleProtocols(systemProtocols: string[] | null): string[] {
    return systemProtocols ? PROTOCOLS.filter((p) => systemProtocols.includes(p)) : [...PROTOCOLS];
}

/** The protocols that get no column, because they are switched off instance-wide. */
export function hiddenProtocols(systemProtocols: string[] | null): string[] {
    const shown = visibleProtocols(systemProtocols);
    return PROTOCOLS.filter((p) => !shown.includes(p));
}

/**
 * The space whose defaults for new CAs the page opens: the space the top-bar scope names, or the
 * space of the CA it names; null, the instance, for any other scope and for a CA of no space.
 */
export function defaultsSpace(scope: { caId: string | null; spaceId: string | null }, cas: readonly TableCa[]): { spaceId: string | null; spaceName: string | null } {
    const spaceId = scope.spaceId ?? (scope.caId ? cas.find((ca) => ca.id === scope.caId)?.spaceId ?? null : null);
    if (!spaceId) return { spaceId: null, spaceName: null };
    const named = cas.find((ca) => ca.spaceId === spaceId && ca.spaceName);
    return { spaceId, spaceName: named?.spaceName ?? null };
}

/**
 * The protocol a link asks the page to open, from its `protocol` query value, when it is one
 * this page shows; null otherwise.
 */
export function linkedProtocol(value: string | null, shown: readonly string[]): string | null {
    const wanted = (value || '').trim().toUpperCase();
    return wanted && shown.includes(wanted) ? wanted : null;
}
