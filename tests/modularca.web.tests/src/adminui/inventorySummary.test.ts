import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { CertificateInventorySummaryModel } from '@shared/generated';
import {
    EXPIRY_CALENDAR_PATH, INVENTORY_SUMMARY_PATH, caPagePath, caRowName, certificateListLink, inventorySummaryParams, inventoryTiles, keyCharts,
} from '@adminui/pages/inventorySummary';
import { shortSerial } from '@shared/serial';
import { HEALTH_SCORE_HINT, HEALTH_SCORE_RULES_HREF } from '@adminui/pages/certReports';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const summary: CertificateInventorySummaryModel = {
    generatedAt: '2027-03-14T06:00:00Z', timeZone: 'America/Denver',
    total: 120, serviceCertificates: 0, active: 90, expired: 20, revoked: 10,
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

    it('has five tiles, the three expiring bands side by side in one, and links Total with status=all', () => {
        const tiles = inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'));
        expect(tiles.map((t) => [t.label, t.value])).toEqual([
            ['Total', 120], ['Active', 90], ['Expiring', 11], ['Expired', 20], ['Revoked', 10],
        ]);
        expect(tiles[0].to).toBe('/certificates?status=all');
        expect(tiles[1].to).toBe('/certificates?status=active');
        expect(tiles[3].to).toBe('/certificates?status=expired');
        expect(tiles[4].to).toBe('/certificates?status=revoked');
        const expiring = tiles[2];
        expect(expiring.to).toBeUndefined();
        expect(expiring.parts?.map((p) => [p.label, p.value, !!p.warn])).toEqual([
            ['in 0–30 days', 4, true], ['in 31–60', 0, false], ['in 61–90', 7, false],
        ]);
        const links = tiles.flatMap((t) => (t.parts ? t.parts.map((p) => p.to) : [t.to!]));
        for (const to of links) expect(new URLSearchParams(to.split('?')[1]).get('status'), to).not.toBeNull();
        expect(inventoryTiles({ ...summary, expiring0To30Days: 0 })[2].parts![0].warn).toBe(false);
        // The CAs' own service certificates are in every count; Total says how many, when there are any.
        expect(tiles[0].sub).toBeUndefined();
        expect(inventoryTiles({ ...summary, serviceCertificates: 3 })[0].sub).toBe('includes 3 service certificates');
        expect(inventoryTiles({ ...summary, serviceCertificates: 1 })[0].sub).toBe('includes 1 service certificate');
        expect(EXPIRY_CALENDAR_PATH).toBe('/certificates/expiry');
    });

    it('links each expiring band to the same whole local days the server counted', () => {
        process.env.TZ = 'America/Denver';
        // 11 PM on Mar 13 in Denver.
        const bands = inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'))[2].parts!;
        expect(bands[0].to).toBe('/certificates?status=active&notAfterFrom=2027-03-13&notAfterTo=2027-04-12');
        expect(bands[1].to).toBe('/certificates?status=active&notAfterFrom=2027-04-13&notAfterTo=2027-05-12');
        expect(bands[2].to).toBe('/certificates?status=active&notAfterFrom=2027-05-13&notAfterTo=2027-06-11');
        process.env.TZ = 'Asia/Tokyo';
        expect(inventoryTiles(summary, new Date('2027-03-14T06:00:00Z'))[2].parts![0].to).toBe('/certificates?status=active&notAfterFrom=2027-03-14&notAfterTo=2027-04-13');
    });

    it('shortens a serial to its first 8 and last 4 digits, in whole octets', () => {
        expect(shortSerial('02C06A1B2C3D4E5F60718293A4B5C6D7')).toBe('02C06A1B…C6D7');
        expect(shortSerial('2C06A1B2C3D4E5F60718293A4B5C6D7')).toBe('02C06A1B…C6D7');
        expect(shortSerial('01AB')).toBe('01AB');
        expect(shortSerial(null)).toBe('');
    });

    it('says what the health score measures and where its rules are', () => {
        expect(HEALTH_SCORE_HINT).toContain('100, less points');
        expect(HEALTH_SCORE_HINT.split(/\s+/).length).toBeLessThanOrEqual(40);
        expect(HEALTH_SCORE_RULES_HREF).toBe('/docs/ui/admin');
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
        // No timeline card: the Expiring tile links to the Expiry Calendar instead.
        expect(page).not.toContain('Expiry Timeline');
        expect(page).toContain('EXPIRY_CALENDAR_PATH');
        // Each table carries its title in its own header, not in a second card around it.
        for (const title of ['Per-CA Breakdown', 'Recently Issued', 'Recently Revoked']) {
            expect(page).toContain(`title="${title}"`);
            expect(page).not.toContain(`<Section title="${title}"`);
        }
        // Health Scores sits beside the key charts, before the tables; the grade legend reads "A: 3".
        expect(page.indexOf('Health Scores')).toBeLessThan(page.indexOf('Algorithm Distribution'));
        expect(page.indexOf('Algorithm Distribution')).toBeLessThan(page.indexOf('Per-CA Breakdown'));
        expect(page).toContain('{g}:</span>');
        // Subject before Serial, the serial shortened with the whole value on hover.
        expect(page.indexOf("{ key: 'subject', header: 'Subject'")).toBeLessThan(page.indexOf("{ key: 'serial', header: 'Serial'"));
        expect(page).toContain('{shortSerial(c.serialNumber)}');
    });
});
