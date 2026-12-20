import { describe, expect, it } from 'vitest';
import { OCSP_NOT_SERVED_REASON, OCSP_NOT_SERVED_SYSTEM_CA, ocspBadgeTitle, ocspRefusingText, ocspRows, ocspStatus } from '@adminui/pages/ocspReadiness';

describe('the badge a CA\'s OCSP state gets', () => {
    it('says Answering for a usable responder, whatever else the feed sends', () => {
        expect(ocspStatus({ mode: 'delegated', problem: null })).toEqual({ status: 'active', label: 'Answering' });
    });

    it('says Refusing when there is a problem, in any mode', () => {
        expect(ocspStatus({ mode: 'delegated', problem: 'revoked' })?.label).toBe('Refusing');
        expect(ocspStatus({ mode: 'none', problem: 'This CA has no OCSP responder certificate.' })?.label).toBe('Refusing');
    });

    it('tells direct signing and switched-off apart from a working responder', () => {
        expect(ocspStatus({ mode: 'direct', problem: null })?.label).toBe('CA key signs');
        expect(ocspStatus({ mode: 'off', problem: null })).toEqual({ status: 'disabled', label: 'Not served' });
    });

    it('is null when the feed reports nothing', () => {
        expect(ocspStatus(null)).toBeNull();
        expect(ocspStatus(undefined)).toBeNull();
    });
});

describe('the hover text on a CA\'s OCSP badge', () => {
    it('gives the refusal reason first', () => {
        expect(ocspBadgeTitle({ label: 'sub', ocspResponder: { mode: 'delegated', problem: 'The responder certificate is revoked.' } }))
            .toBe('The responder certificate is revoked.');
    });

    it('says why OCSP is not served, the server\'s reasons only', () => {
        expect(ocspBadgeTitle({ label: 'issuing', ocspResponder: { mode: 'off', problem: null } })).toBe(OCSP_NOT_SERVED_REASON);
        expect(OCSP_NOT_SERVED_REASON).toMatch(/switched off for this CA or for the instance/);
        expect(OCSP_NOT_SERVED_REASON).toMatch(/revoked or expired/);
    });

    it('says the system signing CA serves no protocol', () => {
        expect(ocspBadgeTitle({ label: 'system-signing-ca', ocspResponder: { mode: 'off', problem: null } })).toBe(OCSP_NOT_SERVED_SYSTEM_CA);
        expect(ocspBadgeTitle({ label: 'System-Signing-CA', ocspResponder: { mode: 'off', problem: null } })).toBe(OCSP_NOT_SERVED_SYSTEM_CA);
    });

    it('says the CA key signs in direct mode, and nothing for a working responder or no report', () => {
        expect(ocspBadgeTitle({ ocspResponder: { mode: 'direct', problem: null } })).toContain("The CA's own key");
        expect(ocspBadgeTitle({ ocspResponder: { mode: 'delegated', problem: null } })).toBeNull();
        expect(ocspBadgeTitle({ ocspResponder: null })).toBeNull();
        expect(ocspBadgeTitle({})).toBeNull();
    });
});

describe('which CAs the OCSP card lists', () => {
    const hierarchy = [
        {
            id: 'root', name: 'Root', ocspResponder: { mode: 'delegated', problem: null },
            children: [
                { id: 'sub', name: 'Sub', ocspResponder: { mode: 'delegated', problem: 'The responder certificate does not carry the OCSP signing extended key usage.' }, children: [] },
            ],
        },
        { id: 'direct', name: 'Direct', ocspResponder: { mode: 'direct', problem: null } },
        { id: 'off', name: 'Off', ocspResponder: { mode: 'off', problem: null } },
        { id: 'none', name: 'No state', ocspResponder: null },
    ];

    it('walks children, and leaves out a CA that serves no OCSP', () => {
        expect(ocspRows(hierarchy).map((r) => r.id).sort()).toEqual(['direct', 'root', 'sub']);
    });

    it('puts a refusing CA first', () => {
        const rows = ocspRows(hierarchy);
        expect(rows[0].id).toBe('sub');
        expect(rows[0].problem).toContain('OCSP signing');
        expect(rows.slice(1).every((r) => r.problem === null)).toBe(true);
    });

    it('is empty for an empty or missing feed', () => {
        expect(ocspRows([])).toEqual([]);
        expect(ocspRows(undefined as any)).toEqual([]);
    });
});

describe('a disabled CA on the OCSP card', () => {
    const hierarchy = [
        { id: 'off-ca', name: 'Retired', isEnabled: false, ocspResponder: { mode: 'delegated', problem: 'The responder certificate expired.' } },
        { id: 'off-ca-ocsp-off', name: 'Quiet', isEnabled: false, ocspResponder: { mode: 'off', problem: null } },
    ];

    it('is listed while its OCSP is on, and left out while it is off', () => {
        expect(ocspRows(hierarchy).map((r) => [r.id, r.caEnabled])).toEqual([['off-ca', false]]);
    });

    it('says its responder cannot be reissued while it is disabled, within the notice rule', () => {
        const text = ocspRefusingText(ocspRows(hierarchy)[0]);
        expect(text).toContain('cannot be reissued while the CA is disabled');
        const words = text.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(ocspRefusingText({ name: 'Root', caEnabled: true })).toBe('OCSP for Root refuses every request');
    });
});
