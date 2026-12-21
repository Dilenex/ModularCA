import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    CLEAR_REASON_MAX, FLAG_BADGE_LABEL, SAME_KEY_TYPE, clearBody, isCompromiseReason, reasonWords, renewalFlagNotice, renewedOnRevokeText, revocationFlags,
    sameKeyOnRevokeText, type RenewalFlag, type RenewedOnRevoke,
} from '@adminui/pages/renewalFlag';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8');
const words = (text: string) => text.trim().split(/\s+/).length;

const FLAG_REASONS = ['Unspecified', 'KeyCompromise', 'CACompromise', 'AffiliationChanged', 'CessationOfOperation', 'PrivilegeWithdrawn', 'AaCompromise'];

const flag = (over: Partial<RenewalFlag> = {}): RenewalFlag => ({
    findingId: 'f1', type: 'RenewedFromRevoked', severity: 'Critical', description: 'Renewed, directly or through later renewals, from a certificate that was revoked.',
    detectedAt: '2026-12-20T10:00:00Z', revokedCertificateId: 'a', revokedSerialNumber: '0A', revocationReason: 'KeyCompromise',
    revokedAt: '2026-12-20T10:00:00Z', sameKey: false, ...over,
});

const renewed = (count: number, truncated = false): RenewedOnRevoke => ({
    count, truncated, flagReasons: FLAG_REASONS,
    certificates: Array.from({ length: Math.min(count, 50) }, (_, i) => ({ certificateId: `c${i}`, serialNumber: `0${i}`, subjectDN: `CN=c${i}`, notAfter: '2027-01-01T00:00:00Z' })),
});

describe('the review flag on a certificate', () => {
    it('says what happened and the two ways out in 20 to 40 words, with or without the same key or a visible source', () => {
        for (const f of [flag(), flag({ sameKey: true }), flag({ revokedSerialNumber: null, revocationReason: null, sameKey: null }), flag({ revocationReason: 'AffiliationChanged' })]) {
            const notice = renewalFlagNotice(f);
            expect(notice.title).toBe('Flagged for review');
            expect(words(notice.detail), notice.detail).toBeGreaterThanOrEqual(20);
            expect(words(notice.detail), notice.detail).toBeLessThanOrEqual(40);
            expect(notice.detail).toMatch(/revoke it or clear the flag/);
        }
        expect(renewalFlagNotice(flag()).detail).toContain('for key compromise');
        expect(renewalFlagNotice(flag({ sameKey: true })).detail).toContain('same key');
        expect(renewalFlagNotice(flag({ revokedSerialNumber: null, revocationReason: null })).detail).toContain('which you cannot view');
    });

    it('says a key shared with a certificate revoked as compromised is exposed, in 20 to 40 words, naming the reason only when the source is visible', () => {
        const visible = renewalFlagNotice(flag({ type: SAME_KEY_TYPE, revocationReason: 'KeyCompromise', sameKey: true }));
        const hidden = renewalFlagNotice(flag({ type: SAME_KEY_TYPE, revokedSerialNumber: null, revocationReason: null, sameKey: null }));
        for (const notice of [visible, hidden]) {
            expect(notice.title).toBe('Flagged for review');
            expect(words(notice.detail), notice.detail).toBeGreaterThanOrEqual(20);
            expect(words(notice.detail), notice.detail).toBeLessThanOrEqual(40);
            expect(notice.detail).toMatch(/Treat the key as exposed/);
        }
        expect(visible.detail).toContain('for key compromise');
        expect(hidden.detail).toContain('which you cannot view');
    });

    it('matches the server: the flag types it writes and descriptions that name no certificate', () => {
        const server = source('ModularCA.Core/Services/RenewalFlags.cs');
        expect(server).toContain(`public const string SameKeyType = "${SAME_KEY_TYPE}";`);
        for (const name of ['RenewedDescription', 'SameKeyDescription']) {
            const text = server.match(new RegExp(`public const string ${name} = "([^"]+)";`))?.[1];
            expect(text, name).toBeTruthy();
            expect(text).not.toMatch(/\{|serial|[0-9A-F]{8}/);
        }
    });

    it('reads revocation reasons as words and knows which ones mean a compromised key', () => {
        expect(reasonWords('KeyCompromise')).toBe('key compromise');
        expect(reasonWords('CACompromise')).toBe('CA compromise');
        expect(reasonWords('AaCompromise')).toBe('AA compromise');
        expect(reasonWords(null)).toBe('an unstated reason');
        expect(isCompromiseReason('keycompromise')).toBe(true);
        expect(isCompromiseReason('CACompromise')).toBe(true);
        expect(isCompromiseReason('CertificateHold')).toBe(false);
    });

    it('needs a reason of at most 500 characters to clear', () => {
        expect(clearBody('  ')).toEqual({ error: 'Say why the flag is cleared.' });
        expect(clearBody('x'.repeat(CLEAR_REASON_MAX + 1))).toEqual({ error: 'The reason is longer than 500 characters.' });
        expect(clearBody('  rebuilt host  ')).toEqual({ reason: 'rebuilt host' });
    });

    it('is shown as an amber Review badge on the list and the page, and cleared through its own endpoint', () => {
        expect(FLAG_BADGE_LABEL).toBe('Review');
        const list = source('modularca.adminui/src/pages/Certificates.tsx');
        expect(list).toMatch(/c\.renewalFlag && .*<StatusBadge status="held" label=\{FLAG_BADGE_LABEL\} \/>/);
        const page = source('modularca.adminui/src/pages/CertificateDetail.tsx');
        expect(page).toContain('<StatusBadge status="held" label={FLAG_BADGE_LABEL} />');
        expect(page).toContain('/renewal-flag/clear');
        expect(page).toContain('border-warn/40 bg-warn-soft');
        expect(source('ModularCA.API/Controllers/v1/Admin/AdminCertificateController.cs')).toContain('[HttpPost("{serial}/renewal-flag/clear")]');
    });
});

describe('the revocation dialog', () => {
    it('counts the renewals a flagging revocation reaches, in 20 to 40 words, and says it revokes none', () => {
        for (const r of [renewed(1), renewed(3), renewed(1000, true)]) {
            const text = renewedOnRevokeText(r, 'KeyCompromise')!;
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
            expect(text).toMatch(/does not revoke/);
        }
        expect(renewedOnRevokeText(renewed(1), 'KeyCompromise')).toMatch(/^1 valid certificate was renewed.* on its page /);
        expect(renewedOnRevokeText(renewed(3), 'KeyCompromise')).toMatch(/ on their pages /);
        expect(renewedOnRevokeText(renewed(3), 'Unspecified')).toMatch(/^3 valid certificates were renewed/);
        expect(renewedOnRevokeText(renewed(1000, true), 'KeyCompromise')).toMatch(/^More than 1000 valid certificates/);
    });

    it('says nothing for a hold, superseded, no renewals or no answer', () => {
        expect(renewedOnRevokeText(renewed(2), 'CertificateHold')).toBeNull();
        expect(renewedOnRevokeText(renewed(2), 'Superseded')).toBeNull();
        expect(renewedOnRevokeText(renewed(0), 'KeyCompromise')).toBeNull();
        expect(renewedOnRevokeText(null, 'KeyCompromise')).toBeNull();
        expect(revocationFlags('KeyCompromise', undefined)).toBe(false);
    });

    it('counts the other certificates over the key a compromise flags, in 20 to 40 words, only for the reasons the server gives', () => {
        const sameKey = (count: number, truncated = false): RenewedOnRevoke => ({ ...renewed(count, truncated), flagReasons: ['KeyCompromise'] });
        for (const r of [sameKey(1), sameKey(4), sameKey(1000, true)]) {
            const text = sameKeyOnRevokeText(r, 'KeyCompromise')!;
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
            expect(text).toMatch(/does not revoke/);
        }
        expect(sameKeyOnRevokeText(sameKey(1), 'KeyCompromise')).toMatch(/^1 other valid certificate certifies this key/);
        expect(sameKeyOnRevokeText(sameKey(4), 'CACompromise')).toBeNull();
        expect(sameKeyOnRevokeText(sameKey(4), 'AffiliationChanged')).toBeNull();
        expect(sameKeyOnRevokeText(sameKey(0), 'KeyCompromise')).toBeNull();
        expect(source('modularca.adminui/src/pages/CertificateDetail.tsx')).toContain('scope?.sameKey');
    });

    it('follows the reasons the server says flag, which leave out only a hold and superseded', () => {
        const server = source('ModularCA.Core/Services/RenewalFlags.cs');
        expect(server).toMatch(/reason is not \(RevocationReason\.CertificateHold or RevocationReason\.Superseded\)/);
        expect(source('ModularCA.API/Controllers/v1/Admin/AdminRevocationController.cs')).toContain('flagReasons = Enum.GetValues<RevocationReason>().Where(RenewalFlags.Flags)');
    });
});
