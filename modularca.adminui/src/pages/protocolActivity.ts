import type { ProtocolActivityModel } from '@shared/generated';
import { toLocalInput } from './auditLogModel';

/** The period System Health's Protocol Activity counts, in hours. */
export const PROTOCOL_ACTIVITY_HOURS = 24;

/** The address of the counts: GET /api/v1/admin/audit/protocol-activity. */
export const protocolActivityPath = (hours = PROTOCOL_ACTIVITY_HOURS) => `/api/v1/admin/audit/protocol-activity?hours=${hours}`;

/** The protocols counted, in the order the card shows them, and their tab of Audit Logs. */
const PROTOCOLS = [
    { key: 'est', label: 'EST' },
    { key: 'scep', label: 'SCEP' },
    { key: 'cmp', label: 'CMP' },
    { key: 'acme', label: 'ACME' },
    { key: 'msae', label: 'MSAE' },
] as const;

export const PROTOCOL_LABELS: readonly string[] = PROTOCOLS.map((p) => p.label);

/** One tile of the card: the protocol, its count and the Audit Logs view of the same records. */
export interface ProtocolActivityTile {
    label: string;
    count: number;
    to: string;
}

/**
 * The answer of the counts endpoint, checked: a missing or non-numeric count, or an unreadable
 * start, throws, so the card shows the counts as unavailable rather than as zero.
 */
export function readProtocolActivity(answer: unknown): ProtocolActivityModel {
    const a = answer as Partial<ProtocolActivityModel> | null;
    if (!a || typeof a !== 'object') throw new Error('unexpected answer');
    for (const p of PROTOCOLS) {
        const n = a[p.key];
        if (typeof n !== 'number' || !Number.isFinite(n)) throw new Error(`no ${p.label} count in the answer`);
    }
    if (typeof a.since !== 'string' || Number.isNaN(new Date(a.since).getTime())) throw new Error('no period start in the answer');
    return a as ProtocolActivityModel;
}

/**
 * The card's tiles. Each links to its protocol's tab of Audit Logs from the start of the period
 * counted, in the reader's time zone to the minute as that page's From box holds it, so the list
 * shows the records counted (and those of the same minute just before the start).
 */
export function protocolActivityTiles(activity: ProtocolActivityModel): ProtocolActivityTile[] {
    const from = toLocalInput(new Date(activity.since));
    return PROTOCOLS.map((p) => ({
        label: p.label,
        count: activity[p.key],
        to: `/audit?${new URLSearchParams({ tab: p.label, from })}`,
    }));
}
