import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { CertificateInventorySummaryModel } from '@shared/generated';
import {
    INVENTORY_SUMMARY_PATH, caPagePath, caRowName, certificateListLink, inventorySummaryParams, inventoryTiles, keyCharts, timelineRows,
} from '@adminui/pages/inventorySummary';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const summary: CertificateInventorySummaryModel = {
    generatedAt: '2027-03-14T06:00:00Z', timeZone: 'America/Denver',
    total: 120, active: 90, expired: 20, revoked: 10,
    expiring0To30Days: 4, expiring31To60Days: 0, expiring61To90Days: 7,
    keys: [], expiryTimeline: [], byCa: [], recentlyIssued: [], recentlyRevoked: [],
};

describe('Certificate Inventory counts', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('asks the server in the console scope and the reader zone', () => {
        expect(INVENTORY_SUMMARY_PATH).toBe('/api/v1/admin/certificates/inventory-summary');
        expect(inventorySummaryParams({ caId: 'ca-1', spaceId: 'sp-1' }, 'Asia/Tokyo').toString()).toBe('timeZone=Asia%2FTokyo&caId=ca-1');
        expect(inventorySummaryParams({ spaceId: 'sp-1' }).toString()).toBe('spaceId=sp-1');
        expect(inventorySummaryParams({}).toString()).toBe('');
    });

    it('links Total with status=all, since a list address with no filter starts on Active', () => {
        const tiles = inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'));
        expect(tiles.map((t) => [t.label, t.value])).toEqual([
            ['Total', 120], ['Active', 90], ['Expiring 0–30 days', 4], ['Expiring 31–60 days', 0], ['Expiring 61–90 days', 7], ['Expired', 20], ['Revoked', 10],
        ]);
        expect(tiles[0].to).toBe('/certificates?status=all');
        expect(tiles[1].to).toBe('/certificates?status=active');
        expect(tiles[5].to).toBe('/certificates?status=expired');
        expect(tiles[6].to).toBe('/certificates?status=revoked');
        for (const t of tiles) expect(new URLSearchParams(t.to.split('?')[1]).get('status'), t.label).not.toBeNull();
        expect(tiles.filter((t) => t.warn).map((t) => t.label)).toEqual(['Expiring 0–30 days']);
    });

    it('links each expiring band to the same whole local days the server counted', () => {
        process.env.TZ = 'America/Denver';
        // 11 PM on Mar 13 in Denver.
        const tiles = inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'));
        expect(tiles[2].to).toBe('/certificates?status=active&notAfterFrom=2027-03-13&notAfterTo=2027-04-12');
        expect(tiles[3].to).toBe('/certificates?status=active&notAfterFrom=2027-04-13&notAfterTo=2027-05-12');
        expect(tiles[4].to).toBe('/certificates?status=active&notAfterFrom=2027-05-13&notAfterTo=2027-06-11');
        process.env.TZ = 'Asia/Tokyo';
        expect(inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'))[2].to).toBe('/certificates?status=active&notAfterFrom=2027-03-14&notAfterTo=2027-04-13');
    });

    it('builds list links with a CA when asked', () => {
        expect(certificateListLink({ status: 'expiring', caId: 'c 1' })).toBe('/certificates?status=expiring&caId=c+1');
    });

    it('folds the counts by key into the algorithm and key size charts as the list names keys', () => {
        const charts = keyCharts([
            { keyAlgorithm: 'RSA', keySize: '2048', count: 5 },
            { keyAlgorithm: 'ECDSA', keySize: '256', count: 5 },
            { keyAlgorithm: 'ML-DSA-65', keySize: '', count: 3 },
            { keyAlgorithm: 'Ed25519', keySize: '256', count: 1 },
            { keyAlgorithm: 'RSA', keySize: '4096', count: 2 },
            { keyAlgorithm: '', keySize: '', count: 1 },
        ]);
        expect(charts.algorithms).toEqual([['ECDSA-P-256', 5], ['RSA-2048', 5], ['ML-DSA-65', 3], ['RSA-4096', 2], ['Ed25519', 1], ['Unknown', 1]]);
        expect(charts.keySizes).toEqual([['2048', 5], ['P-256', 5], ['4096', 2]]);
        expect(charts.total).toBe(17);
        expect(charts.sizedTotal).toBe(12);
        expect(keyCharts([])).toEqual({ algorithms: [], keySizes: [], total: 0, sizedTotal: 0 });
    });

    it('labels the timeline months, the current one first and the next after it', () => {
        const rows = timelineRows([
            { period: '2026-12', year: 2026, month: 12, count: 3 },
            { period: '2027-01', year: 2027, month: 1, count: 0 },
            { period: '2027-02', year: 2027, month: 2, count: 9 },
        ]);
        expect(rows.map((r) => [r.label, r.count, r.current, r.next])).toEqual([
            ['Dec 2026', 3, true, false], ['Jan 2027', 0, false, true], ['Feb 2027', 9, false, false],
        ]);
    });

    it('names a CA row and links it to the CA page; a row with no CA has no link', () => {
        expect(caRowName({ caId: 'a', caName: 'Issuing CA', caLabel: 'issuing' })).toBe('Issuing CA');
        expect(caRowName({ caId: 'a', caName: null, caLabel: 'issuing' })).toBe('issuing');
        expect(caRowName({ caId: null, caName: null, caLabel: null })).toBe('No linked CA');
        expect(caPagePath({ caId: 'a/b' })).toBe('/authorities/manage/a%2Fb');
        expect(caPagePath({ caId: null })).toBeNull();
    });

    it('counts on the server, follows the scope only, and shows common names', () => {
        const page = source('pages/CertInventory.tsx');
        expect(page).toContain('INVENTORY_SUMMARY_PATH');
        expect(page).not.toContain('apiGetAllPages');
        expect(page).not.toContain('truncated');
        expect(page).not.toContain('setCaFilter');
        expect(page).not.toContain("'Filter'");
        expect(page).toContain('/api/v1/admin/certificates/health/summary${caQuery()}');
        expect(page).toContain('Algorithm Distribution (Active Certificates)');
        // The CA name opens the CA's page, and looks like the link it is.
        expect(page).toContain('<Link to={to} className="text-accent-ink truncate hover:underline"');
        expect(page).toContain('Key Size Distribution (Active Certificates)');
        expect(page).toContain('{dnDisplayName(c.subjectDN)}');
        expect(page).toContain('{dnDisplayName(c.issuer)');
        // The timeline stands right under the tiles.
        expect(page.indexOf('Expiry Timeline')).toBeLessThan(page.indexOf('Health Scores'));
        expect(page.indexOf('tiles.map')).toBeLessThan(page.indexOf('Expiry Timeline'));
    });
});
