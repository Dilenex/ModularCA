import { describe, expect, it } from 'vitest';
import { issuedCertificatePath, issuedCertificateStatus } from '@adminui/pages/requestQueue';
import { PQC_ONLY_SSH_NEW_REASON, sshBlockedByPqcOnly } from '@adminui/pages/pqcOnly';
import type { PqcOnlyState } from '@shared/generated';

/** Pending Requests: an issued request's certificate and what it is now. */
describe('an issued request', () => {
    it('links to its certificate by serial', () => {
        expect(issuedCertificatePath({ issuedCertificateId: 'id', issuedCertificateSerial: '0A1B' })).toBe('/certificates/0A1B');
        expect(issuedCertificatePath({ issuedCertificateId: 'id', issuedCertificateSerial: null })).toBeNull();
        expect(issuedCertificatePath({})).toBeNull();
    });

    it('says what the certificate is now, not only that it was issued', () => {
        expect(issuedCertificateStatus({ issuedCertificateStatus: 'revoked' })).toBe('revoked');
        expect(issuedCertificateStatus({ issuedCertificateStatus: 'Expired' })).toBe('expired');
        expect(issuedCertificateStatus({ issuedCertificateStatus: 'active' })).toBe('active');
        expect(issuedCertificateStatus({ issuedCertificateStatus: 'unknown' })).toBeNull();
        expect(issuedCertificateStatus({})).toBeNull();
    });
});

/** The SSH pages follow the server: only the instance's own PQC Only stops SSH (MCA-POL-005). */
describe('PQC Only on the SSH pages', () => {
    const state = (instanceSince: string | null, spaceSince: string | null): PqcOnlyState => ({
        instanceSince,
        instanceTurnOffCeremonyId: null,
        spaces: [{ spaceId: 'a', name: 'Alpha', ownSince: spaceSince, since: spaceSince, source: spaceSince ? 'space' : null, turnOffCeremonyId: null }],
        canChange: true,
        canTurnOffDirectly: false,
    });

    it('blocks SSH while the instance is in the mode', () => {
        expect(sshBlockedByPqcOnly(state('2026-12-01T00:00:00Z', null))).toBe(true);
    });

    it('does not block SSH for a space in the mode, or with no state', () => {
        expect(sshBlockedByPqcOnly(state(null, '2026-12-01T00:00:00Z'))).toBe(false);
        expect(sshBlockedByPqcOnly(null)).toBe(false);
    });

    it('gives the reason beside the disabled button in a few words', () => {
        expect(PQC_ONLY_SSH_NEW_REASON.split(/\s+/).length).toBeLessThanOrEqual(20);
    });
});
