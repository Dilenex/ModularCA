import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { CaServiceUse } from '@adminui/pages/caDetailTabs';
import {
    HOLD_REASON, bulkServiceRevocationNotice, caServicePageHref, offersReplacement, replacedAndRevokedText, replacementPendingNotice,
    replacementRequest, replacementSerial, serviceRevocationNotice, serviceRowLabel, serviceRowsAmong,
} from '@adminui/pages/serviceCertRevocation';

/**
 * The warning before a CA's OCSP responder, TSA or CMP signer is revoked or held, the offer to
 * issue a replacement first, and the bulk warning, as the certificate page, the Dashboard's quick
 * revoke and the list's bulk revoke show them.
 */
const source = (path: string) => readFileSync(resolve(__dirname, '../../../../modularca.adminui/src', path), 'utf8').replace(/\r\n/g, '\n');
const use = (role: string, currentKey = true, generation: number | null = null): CaServiceUse =>
    ({ caId: 'ca-1', caName: 'Issuing CA', role, currentKey, generation });
const words = (n: { title: string; detail: string }) => `${n.title} ${n.detail}`.split(/\s+/).filter(Boolean).length;

describe('the warning before a service certificate is revoked', () => {
    it('names the CA, the role and what stops working, for each role', () => {
        const ocsp = serviceRevocationNotice(use('ocspResponder'), false);
        expect(ocsp.title).toBe('This is the OCSP responder certificate of Issuing CA');
        expect(ocsp.detail).toContain('refuse every OCSP status check');
        const tsa = serviceRevocationNotice(use('tsa'), false);
        expect(tsa.title).toContain('TSA signer');
        expect(tsa.detail).toContain('verifiers that check revocation reject every new timestamp');
        const cmp = serviceRevocationNotice(use('cmpSigner'), false);
        expect(cmp.detail).toContain('CMP answers with the CA certificate');
        for (const n of [ocsp, tsa, cmp]) {
            expect(words(n)).toBeGreaterThanOrEqual(20);
            expect(words(n)).toBeLessThanOrEqual(40);
        }
    });

    it('says a hold lasts until it is lifted', () => {
        const held = serviceRevocationNotice(use('ocspResponder'), true);
        expect(held.detail).toMatch(/^Putting it on hold/);
        expect(held.detail).toContain('until the hold is lifted');
    });

    it('for an older key says it ends with that key and points at Keys & Renewal', () => {
        const old = use('ocspResponder', false, 3);
        const n = serviceRevocationNotice(old, false);
        expect(n.title).toBe('Key generation 3 of Issuing CA still uses this OCSP responder certificate');
        expect(n.detail).toContain('ends with that key');
        expect(words(n)).toBeLessThanOrEqual(40);
        expect(caServicePageHref(old)).toBe('/authorities/manage/ca-1?tab=keys');
        expect(caServicePageHref(use('tsa'))).toBe('/authorities/manage/ca-1?tab=services');
    });
});

describe('issuing a replacement first', () => {
    it('is offered only for the current key, not for a hold, and only to who manages the CA', () => {
        expect(offersReplacement(use('ocspResponder'), 'KeyCompromise', true)).toBe(true);
        expect(offersReplacement(use('ocspResponder'), HOLD_REASON, true)).toBe(false);
        expect(offersReplacement(use('ocspResponder'), 'KeyCompromise', false)).toBe(false);
        expect(offersReplacement(use('ocspResponder', false, 2), 'KeyCompromise', true)).toBe(false);
        expect(offersReplacement(null, 'KeyCompromise', true)).toBe(false);
    });

    it('reissues that one role on the CA and does not revoke the old certificate there', () => {
        expect(replacementRequest(use('tsa'))).toEqual({
            path: '/api/v1/admin/authorities/ca-1/reissue-infrastructure',
            body: { reissueOcspResponder: false, reissueTsa: true, reissueCmpSigner: false, revokeSuperseded: false },
        });
        expect(replacementRequest(use('cmpSigner')).body.reissueCmpSigner).toBe(true);
    });

    it('reads the new serial from the answer, and says plainly when the revocation is still to do', () => {
        expect(replacementSerial({ newOcspResponderSerial: '0A1B', newTsaSerial: null })).toBe('0A1B');
        expect(replacementSerial({ newCmpSignerSerial: '0C' })).toBe('0C');
        expect(replacementSerial({})).toBeNull();
        expect(replacementSerial(null)).toBeNull();
        const pending = replacementPendingNotice(use('ocspResponder'), '0A:1B');
        expect(pending.title).toContain('NOT revoked yet');
        expect(pending.detail).toContain('Issuing CA now uses the new OCSP responder certificate 0A:1B');
        expect(replacedAndRevokedText('0A:1B')).toBe('Replacement 0A:1B is in use, and the old certificate is revoked.');
    });
});

describe('the bulk revocation', () => {
    it('lists the service certificates among the selected rows with their CA, and offers no replacement', () => {
        const rows = serviceRowsAmong([
            { serialNumber: '01', caServiceUse: use('ocspResponder') },
            { serialNumber: '02', caServiceUse: null },
            undefined,
            { serialNumber: '03', caServiceUse: { ...use('tsa', false, 4), caId: 'ca-2', caName: 'Other CA' } },
        ]);
        expect(rows.map((r) => r.serialNumber)).toEqual(['01', '03']);
        const n = bulkServiceRevocationNotice(rows, false);
        expect(n.title).toBe('2 selected certificates are CA service certificates');
        expect(n.detail).toContain('for the 2 CAs below');
        expect(words(n)).toBeLessThanOrEqual(40);
        expect(serviceRowLabel(rows[0].caServiceUse)).toBe('OCSP responder of Issuing CA');
        expect(serviceRowLabel(rows[1].caServiceUse)).toBe('TSA signer of Other CA, key generation 4');
        expect(bulkServiceRevocationNotice(rows.slice(0, 1), true).title).toBe('One selected certificate is a CA service certificate');
        expect(source('pages/Certificates.tsx')).toContain('<BulkServiceRevocationWarning');
    });
});

describe('every place that revokes a certificate', () => {
    it('shows the service certificate section, and the certificate page shows days in the viewer\'s zone', () => {
        const detail = source('pages/CertificateDetail.tsx');
        expect(detail).toContain('<ServiceRevocationSection state={serviceRevocation}');
        expect(detail).not.toContain('String(c.notAfter).slice(0, 10)');
        expect(source('pages/Dashboard.tsx')).toContain('<ServiceRevocationSection state={quickRevokeService}');
    });
});
