import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { caLessTokensWarning } from '@adminui/pages/dashboardModel';
import { DASHBOARD_TOP_IDS, dashboardCards } from '@adminui/pages/dashboardLayout';
import { ENDED_WITHOUT_CA_PATH, credentialStatus, credentialsQuery, endedWithoutCaFilter } from '@adminui/components/enrollmentForm';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');
const words = (text: string) => text.trim().split(/\s+/).length;

/**
 * Enrollment tokens made before 0.5.0 without a CA are expired: the Dashboard warns whoever may
 * manage enrollment tokens while one would otherwise still work, links to the list filtered to
 * them, and keeps no dismissal.
 */
describe('the warning about enrollment tokens made without a CA', () => {
    it('gives the count in 20 to 40 words, in American spelling, and is null for none', () => {
        for (const n of [1, 3, 120]) {
            const text = caLessTokensWarning(n)!;
            expect(text).toContain(`${n} enrollment`);
            expect(text).toContain('without a CA');
            expect(text).toContain('refused as expired');
            expect(words(text)).toBeGreaterThanOrEqual(20);
            expect(words(text)).toBeLessThanOrEqual(40);
            expect(text).not.toMatch(/enrol[^l]|behaviour|licence/);
        }
        expect(caLessTokensWarning(1)).toContain('token was');
        expect(caLessTokensWarning(2)).toContain('tokens were');
        for (const none of [0, -1, null, undefined, '3', Number.NaN])
            expect(caLessTokensWarning(none)).toBeNull();
    });

    it('is an amber static card on the Dashboard, read from the count endpoint, with no dismissal', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain("'/api/v1/admin/enrollment-tokens/ended-without-ca'");
        expect(dashboard).toContain('allows(ENROLLMENT_CREDENTIALS)');
        expect(dashboard).toContain("if (caLessWarning) tops.push('tokens');");
        expect(dashboard).toContain('to={ENDED_WITHOUT_CA_PATH}');
        const card = dashboard.slice(dashboard.indexOf('tokens: caLessWarning && ('), dashboard.indexOf('administrators: multipleAdmins && ('));
        expect(card).toContain('bg-warn-soft border border-warn/40');
        expect(card).not.toMatch(/Dismiss|preferences/);
        expect(DASHBOARD_TOP_IDS).toContain('tokens');
        expect(dashboardCards({ tops: ['tokens'], tiles: [], activity: false, requests: false })[0]).toMatchObject({ id: 'tokens', static: 'top' });
    });
});

describe('the Enrollment Credentials page filtered to them', () => {
    it('is reached by its own address and asks the server for only those tokens', () => {
        expect(ENDED_WITHOUT_CA_PATH).toBe('/enrollment?endedWithoutCa=1');
        expect(endedWithoutCaFilter('?endedWithoutCa=1')).toBe(true);
        expect(endedWithoutCaFilter(new URLSearchParams('endedWithoutCa=0'))).toBe(false);
        expect(endedWithoutCaFilter('')).toBe(false);
        expect(credentialsQuery({ page: 1, pageSize: 25, search: '', endedWithoutCa: true })).toContain('endedWithoutCa=true');
        expect(credentialsQuery({ page: 1, pageSize: 25, search: '' })).not.toContain('endedWithoutCa');
    });

    it('drops the console scope for that list, shows the reason, and offers the way back', () => {
        const page = source('pages/EnrollmentManagement.tsx');
        expect(page).toContain("${endedWithoutCa ? '' : caQuery(true)}");
        expect(page).toContain('title={t.statusReason || undefined}');
        expect(page).toContain("label: 'Why expired'");
        expect(page).toContain('Show all credentials');
    });

    it('takes the server status of such a token, Expired, whatever its expiry date says', () => {
        expect(credentialStatus({ status: 'Expired', expiresAt: '2999-01-01T00:00:00Z', statusReason: 'Made before 0.5.0 without a CA; no longer valid. Create a new token.' })).toBe('Expired');
    });
});
