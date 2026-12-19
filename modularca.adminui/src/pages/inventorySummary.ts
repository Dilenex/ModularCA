/*
 * The pure parts of Certificate Inventory: the summary's address, the tiles and their links to the
 * certificate list, the key charts and the serials. No JSX, so the web tests can cover it.
 */
import type { CertificateInventoryByCaModel, CertificateInventorySummaryModel, CertificateKeyCountModel } from '@shared/generated';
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

/** The Expiry Calendar, which the Expiring tile links to for anything past 90 days. */
export const EXPIRY_CALENDAR_PATH = '/certificates/expiry';

/** One count of a tile that holds several, with the words that say what it counts and the list it opens. */
export interface InventoryTilePart {
    label: string;
    value: number;
    to: string;
    /** Amber: certificates that expire within 30 days. */
    warn?: boolean;
}

/** One tile at the top of the page: a count and the list it opens, or several counts side by side. */
export interface InventoryTile {
    key: string;
    label: string;
    value: number;
    sub?: string;
    to?: string;
    parts?: InventoryTilePart[];
}

/**
 * The five tiles: Total, Active, Expiring, Expired and Revoked. Total says under it how many of
 * its certificates are a CA's service certificates (OCSP responder, TSA, CMP signer), when there
 * are any: every count here includes them. Expiring holds the three bands side by side. The bands are exclusive whole local days, as the server counted them in the reader's
 * zone, and each links to the list with the same days: band 0–30 from today through the 30th day
 * from today, both included.
 */
export function inventoryTiles(s: CertificateInventorySummaryModel, now: Date = new Date()): InventoryTile[] {
    const day = (n: number) => localDayFromNow(n, now);
    const band = (label: string, value: number, from: number, to: number, warn = false): InventoryTilePart =>
        ({ label, value, warn: warn && value > 0, to: certificateListLink({ status: 'active', notAfterFrom: day(from), notAfterTo: day(to) }) });
    return [
        {
            key: 'total', label: 'Total', value: s.total, to: certificateListLink({ status: 'all' }),
            ...(s.serviceCertificates > 0 ? { sub: `includes ${s.serviceCertificates} service certificate${s.serviceCertificates === 1 ? '' : 's'}` } : {}),
        },
        { key: 'active', label: 'Active', value: s.active, to: certificateListLink({ status: 'active' }) },
        {
            key: 'expiring', label: 'Expiring', value: s.expiring0To30Days + s.expiring31To60Days + s.expiring61To90Days,
            sub: 'active certificates, by days from today',
            parts: [
                band('in 0–30 days', s.expiring0To30Days, 0, 30, true),
                band('in 31–60', s.expiring31To60Days, 31, 60),
                band('in 61–90', s.expiring61To90Days, 61, 90),
            ],
        },
        { key: 'expired', label: 'Expired', value: s.expired, to: certificateListLink({ status: 'expired' }) },
        { key: 'revoked', label: 'Revoked', value: s.revoked, to: certificateListLink({ status: 'revoked' }) },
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

/** What a per-CA row is called: the CA's name, else its label; a row without a CA holds certificates whose issuer resolves to none. */
export function caRowName(row: Pick<CertificateInventoryByCaModel, 'caId' | 'caName' | 'caLabel'>): string {
    if (!row.caId) return 'No linked CA';
    return row.caName || row.caLabel || row.caId;
}

/** The CA's page, or null for the row without a CA. */
export function caPagePath(row: Pick<CertificateInventoryByCaModel, 'caId'>): string | null {
    return row.caId ? `/authorities/manage/${encodeURIComponent(row.caId)}` : null;
}

