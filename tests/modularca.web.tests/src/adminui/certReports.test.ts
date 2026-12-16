import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    DISTRIBUTION_BAR, caCertificatesSentence, complianceAlgorithmLabel, distribution, expiryWindowCaption, keyAlgorithmInfo, notGradedSentence,
} from '@adminui/pages/certReports';
import { referenceHeader } from '@adminui/pages/postQuantumReadinessModel';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

describe('a key as the certificate reports name it', () => {
    it('gives a size only where the size is the strength', () => {
        expect(keyAlgorithmInfo('RSA', '2048')).toEqual({ algorithm: 'RSA-2048', keySize: '2048' });
        expect(keyAlgorithmInfo('ECDSA', '384')).toEqual({ algorithm: 'ECDSA-P-384', keySize: 'P-384' });
        expect(keyAlgorithmInfo('DSA', '2048')).toEqual({ algorithm: 'DSA-2048', keySize: 'DSA 2048' });
        for (const name of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'Ed25519', 'Ed448'])
            expect(keyAlgorithmInfo(name, '')).toEqual({ algorithm: name, keySize: null });
        // The list API sends 256 for Ed25519; it is still named by its parameter set.
        expect(keyAlgorithmInfo('Ed25519', '256').keySize).toBeNull();
        expect(keyAlgorithmInfo('MLDSA65-ECDSA-P384-SHA512', '')).toMatchObject({ keySize: null });
        expect(keyAlgorithmInfo('MLDSA65-ECDSA-P384-SHA512', '').algorithm).not.toBe('MLDSA65-ECDSA-P384-SHA512');
    });

    it('says Unknown only when no algorithm was given, and never a bare question mark', () => {
        expect(keyAlgorithmInfo('', '')).toEqual({ algorithm: 'Unknown', keySize: null });
        expect(keyAlgorithmInfo(null, undefined)).toEqual({ algorithm: 'Unknown', keySize: null });
        expect(keyAlgorithmInfo('RSA', '')).toEqual({ algorithm: 'RSA', keySize: null });
        expect(keyAlgorithmInfo('ML-DSA-65', '').algorithm).not.toMatch(/Unknown/);
    });

    it('labels a compliance distribution row without an empty or unknown size', () => {
        expect(complianceAlgorithmLabel({ algorithm: 'ML-DSA-65', keySize: '' })).toBe('ML-DSA-65');
        expect(complianceAlgorithmLabel({ algorithm: 'ML-DSA-65', keySize: 'Unknown' })).toBe('ML-DSA-65');
        expect(complianceAlgorithmLabel({ algorithm: 'RSA', keySize: '3072' })).toBe('RSA 3072');
        expect(complianceAlgorithmLabel({ algorithm: 'ECDSA', keySize: 'P-256' })).toBe('ECDSA P-256');
    });
});

describe('a distribution', () => {
    it('counts by key, largest first, and leaves out what has no key', () => {
        const keys = ['P-256', null, '2048', 'P-256', null];
        expect(distribution(keys, (k) => k)).toEqual([['P-256', 2], ['2048', 1]]);
        expect(distribution([null, null], (k) => k)).toEqual([]);
    });

    it('is drawn in one neutral color on Certificate Inventory and Compliance', () => {
        expect(DISTRIBUTION_BAR).toBe('bg-ink-faint');
        for (const page of ['pages/CertInventory.tsx', 'pages/Compliance.tsx']) {
            const text = source(page);
            expect(text).toContain('${DISTRIBUTION_BAR}');
            expect(text).not.toMatch(/bg-series-\d/);
        }
        expect(source('pages/Compliance.tsx')).not.toMatch(/h-full bg-(accent|warn) rounded/);
    });

    it('leaves the key size card out when no key has a size, and says no size is estimated', () => {
        const page = source('pages/CertInventory.tsx');
        expect(page).toContain('{keySizeDist.length > 0 && (');
        expect(page).not.toMatch(/estimated from available certificate metadata/);
    });
});

describe('the captions and sentences of the report pages', () => {
    it('say which months the Expiry Calendar tiles count, so a zero is not read as "none at all"', () => {
        expect(expiryWindowCaption(new Date(2026, 11, 1), new Date(2027, 10, 1), false))
            .toBe('Certificates that expire from Dec 2026 through Nov 2027, by their state today.');
        expect(expiryWindowCaption(new Date(2027, 2, 1), new Date(2027, 2, 1), false))
            .toBe('Certificates that expire in Mar 2027, by their state today.');
        expect(expiryWindowCaption(new Date(2020, 0, 1), new Date(2030, 0, 1), true)).toBe('Every certificate in scope, by its state today.');
        expect(source('pages/ExpiryCalendar.tsx')).toContain('expiryWindowCaption(monthSeq[0].date, monthSeq[monthSeq.length - 1].date, rangeMonths === 0 && !windowOverride)');
    });

    it('say how many revoked certificates the health score leaves ungraded', () => {
        expect(notGradedSentence(0)).toBe('');
        expect(notGradedSentence(undefined)).toBe('');
        expect(notGradedSentence(1)).toBe('Not graded: 1 revoked certificate. It is left out of the average.');
        expect(notGradedSentence(1200)).toBe('Not graded: 1,200 revoked certificates. They are left out of the average.');
    });

    it('give the CA certificates their own line on Compliance', () => {
        expect(caCertificatesSentence({ total: 2, active: 2 })).toBe('2 CA certificates (2 active), counted apart. They are in the findings and the CSV export.');
        expect(caCertificatesSentence({ total: 1, active: 0 })).toBe('1 CA certificate (0 active), counted apart. They are in the findings and the CSV export.');
        expect(caCertificatesSentence(undefined)).toBe('No CA certificates in scope.');
    });

    it('use no em dash in the page subtitles', () => {
        for (const page of ['pages/Compliance.tsx', 'pages/ExpiryCalendar.tsx']) {
            const subtitle = source(page).match(/<p className="text-sm text-ink-muted mt-1">([\s\S]*?)<\/p>/);
            expect(subtitle, page).not.toBeNull();
            expect(subtitle![1]).not.toContain('—');
        }
    });
});

describe('the scope of the report pages', () => {
    it('Compliance follows the console scope for its report, findings and export, with no CA id box', () => {
        const page = source('pages/Compliance.tsx');
        expect(page).toContain('useScope()');
        expect(page).toContain("`/api/v1/admin/compliance?includeResolved=true${caQuery(true)}`");
        expect(page).toContain('`/api/v1/admin/compliance/summary${caQuery()}`');
        expect(page).not.toContain('CA Filter');
        expect(page).not.toContain('placeholder="CA ID');
    });

    it('Expiry Calendar follows the console scope and has no CA picker of its own', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).not.toContain('/api/v1/admin/authorities');
        expect(page).not.toContain("'All CAs'");
    });

    it('Compliance uses only the three button styles', () => {
        const page = source('pages/Compliance.tsx');
        expect(page).not.toMatch(/bg-ok-soft text-ok border/);
        expect(page).not.toMatch(/text-ok bg-ok-soft/);
    });
});

/**
 * Roughly how wide a DataTable header needs to be, in px, to show whole: its uppercase 12px label
 * (about 8.6px a character and 4px a space), the cell's 24px of padding, and 14px for the sort arrow.
 * Calibrated on the readiness page as seen: "STOPPED CAS" fit in 130, "WITHIN 1 YEAR" did not.
 */
function headerWidth(header: string, sortable: boolean): number {
    const spaces = header.split(' ').length - 1;
    return (header.length - spaces) * 8.6 + spaces * 4 + 24 + (sortable ? 14 : 0);
}

/** Every column of a page declared on one line with a literal header and a default width. */
function columnsOf(page: string): { header: string; width: number; sortable: boolean }[] {
    return source(page).split(/\r?\n/)
        .map((line) => ({ line, header: line.match(/header: '([^']+)'/)?.[1], width: line.match(/defaultWidth: (\d+)/)?.[1] }))
        .filter((c) => c.header && c.width)
        .map((c) => ({ header: c.header!, width: Number(c.width), sortable: /sortable: true/.test(c.line) }));
}

describe('the column headings of the report pages', () => {
    it('calibrates the estimate on what was seen', () => {
        expect(headerWidth('Stopped CAs', true)).toBeLessThanOrEqual(130);
        expect(headerWidth('Within 1 year', true)).toBeGreaterThan(130);
        expect(headerWidth('Beyond 3 years', true)).toBeGreaterThan(140);
    });

    it.each(['pages/PostQuantumReadiness.tsx', 'pages/CertInventory.tsx', 'pages/Compliance.tsx'])('are readable whole at their default widths on %s', (page) => {
        const columns = columnsOf(page);
        expect(columns.length).toBeGreaterThan(3);
        for (const c of columns) expect(c.width, `${page}: ${c.header}`).toBeGreaterThanOrEqual(headerWidth(c.header, c.sortable));
    });

    it('fits the readiness date column for the longest date it can name', () => {
        const line = source('pages/PostQuantumReadiness.tsx').split(/\r?\n/).find((l) => l.includes("key: 'afterReference'"))!;
        const width = Number(line.match(/defaultWidth: (\d+)/)![1]);
        expect(width).toBeGreaterThanOrEqual(headerWidth(referenceHeader('2030-12-31T00:00:00Z')!, true));
    });
});
