/*
 * The pure parts of Certificate Inventory: the summary's address, the tiles and their links to the
 * certificate list, the key charts and the expiry timeline. No JSX, so the web tests can cover it.
 */
import type { CertificateExpiryMonthModel, CertificateInventoryByCaModel, CertificateInventorySummaryModel, CertificateKeyCountModel } from '@shared/generated';
import { keyAlgorithmInfo } from './certReports';
import { localDayFromNow } from './localDays';

/** The address of the counts: GET /api/v1/admin/certificates/inventory-summary, in the console's scope and the reader's zone. */
export function inventorySummaryParams(scope: { caId?: string | null; spaceId?: string | null }, timeZone?: string): URLSearchParams {
    const params = new URLSearchParams();
    if (timeZone) params.set('timeZone', timeZone);
    if (scope.caId) params.set('caId', scope.caId);
    else if (scope.spaceId) params.set('spaceId', scope.spaceId);
    return params;
}

export const INVENTORY_SUMMARY_PATH = '/api/v1/admin/certificates/inventory-summary';

/**
 * A link to the certificate list with the filter a tile counted. The list follows the console's
 * scope itself, so no CA or space is added. With no status the list would start on Active, so a
 * count of every status says `status=all`.
 */
export function certificateListLink(filter: { status: 'all' | 'active' | 'expired' | 'revoked' | 'expiring'; notAfterFrom?: string; notAfterTo?: string; caId?: string }): string {
    const params = new URLSearchParams({ status: filter.status });
    if (filter.notAfterFrom) params.set('notAfterFrom', filter.notAfterFrom);
    if (filter.notAfterTo) params.set('notAfterTo', filter.notAfterTo);
    if (filter.caId) params.set('caId', filter.caId);
    return `/certificates?${params.toString()}`;
}

/** One count at the top of the page and the list it opens. */
export interface InventoryTile {
    label: string;
    value: number;
    sub?: string;
    /** Amber: certificates that expire within 30 days. */
    warn?: boolean;
    to: string;
}

/**
 * The seven tiles. The expiring bands are exclusive whole local days, as the server counted them
 * in the reader's zone, and each links to the list with the same days: band 0–30 from today
 * through the 30th day from today, both included.
 */
export function inventoryTiles(s: CertificateInventorySummaryModel, now: Date = new Date()): InventoryTile[] {
    const day = (n: number) => localDayFromNow(n, now);
    return [
        { label: 'Total', value: s.total, to: certificateListLink({ status: 'all' }) },
        { label: 'Active', value: s.active, to: certificateListLink({ status: 'active' }) },
        { label: 'Expiring 0–30 days', value: s.expiring0To30Days, sub: 'active, expires within 30 days', warn: s.expiring0To30Days > 0, to: certificateListLink({ status: 'active', notAfterFrom: day(0), notAfterTo: day(30) }) },
        { label: 'Expiring 31–60 days', value: s.expiring31To60Days, sub: 'active, not counted above', to: certificateListLink({ status: 'active', notAfterFrom: day(31), notAfterTo: day(60) }) },
        { label: 'Expiring 61–90 days', value: s.expiring61To90Days, sub: 'active, not counted above', to: certificateListLink({ status: 'active', notAfterFrom: day(61), notAfterTo: day(90) }) },
        { label: 'Expired', value: s.expired, to: certificateListLink({ status: 'expired' }) },
        { label: 'Revoked', value: s.revoked, to: certificateListLink({ status: 'revoked' }) },
    ];
}

/** The two key charts: by algorithm, and by size for the keys whose size is their strength. */
export interface KeyCharts {
    algorithms: [string, number][];
    keySizes: [string, number][];
    /** Active certificates counted by algorithm. */
    total: number;
    /** Of those, the ones with a size (RSA, DSA, ECDSA). */
    sizedTotal: number;
}

/** Folds the server's counts by key into the charts, naming each key as the list does; largest first, ties by name. */
export function keyCharts(keys: readonly CertificateKeyCountModel[]): KeyCharts {
    const algorithms = new Map<string, number>();
    const sizes = new Map<string, number>();
    let total = 0;
    for (const k of keys) {
        const info = keyAlgorithmInfo(k.keyAlgorithm, k.keySize);
        algorithms.set(info.algorithm, (algorithms.get(info.algorithm) ?? 0) + k.count);
        if (info.keySize) sizes.set(info.keySize, (sizes.get(info.keySize) ?? 0) + k.count);
        total += k.count;
    }
    const sorted = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const keySizes = sorted(sizes);
    return { algorithms: sorted(algorithms), keySizes, total, sizedTotal: keySizes.reduce((n, [, c]) => n + c, 0) };
}

/** One month of the expiry timeline as the page draws it. */
export interface TimelineRow {
    period: string;
    label: string;
    count: number;
    /** The current month: red. */
    current: boolean;
    /** The next month: amber. */
    next: boolean;
}

/** The server's months, the current one first, labeled "Dec 2026". */
export function timelineRows(months: readonly CertificateExpiryMonthModel[]): TimelineRow[] {
    return months.map((m, i) => ({
        period: m.period,
        label: new Date(m.year, m.month - 1, 1).toLocaleDateString('en-US', { month: 'short', year: 'numeric' }),
        count: m.count,
        current: i === 0,
        next: i === 1,
    }));
}

/** What a per-CA row is called: the CA's name, else its label; a row without a CA holds certificates whose issuer resolves to none. */
export function caRowName(row: Pick<CertificateInventoryByCaModel, 'caId' | 'caName' | 'caLabel'>): string {
    if (!row.caId) return 'No linked CA';
    return row.caName || row.caLabel || row.caId;
}

/** The CA's page, or null for the row without a CA. */
export function caPagePath(row: Pick<CertificateInventoryByCaModel, 'caId'>): string | null {
    return row.caId ? `/authorities/manage/${encodeURIComponent(row.caId)}` : null;
}
