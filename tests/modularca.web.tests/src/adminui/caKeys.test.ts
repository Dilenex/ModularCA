import { describe, expect, it } from 'vitest';
import {
    RECERTIFY_NOTICE, RETIRE_KEY_WARNING, ROOT_LINKS_NOTICE, ROOT_REKEY_WARNING, advisoriesToAcknowledge, allLinks, canRetire, finalCrlSummary, generationBadge, showsFinalCrlColumn, linkBadge,
    linkFileName, linkYearsProblem, rekeyActions, rekeyAlgorithmGroups, rekeyAlgorithmUnder, rekeyYearsProblem, retirementCounts,
    SYSTEM_KEY_REKEY_WARNING, admitsSystemKey, isSystemSigningCa, systemKeyMoveNotice, systemKeyMovePending,
    CROSS_CERTIFICATES_NOTICE, CROSS_CERTIFY_WARNING, canSetCrossInChains, crossBadge, crossFileName, crossPathLengthProblem, crossRoleLabel, crossYearsProblem,
    OLD_CHAINS_ACKNOWLEDGE, oldChainsWarning, retireCeremonyOldChains, retireDisabled, retireRequestBody, retirementValidBelow,
    type CaCrossCertificateRow, type CaKeyGenerationRow,
} from '@adminui/pages/caKeys';

const gen = (generation: number, state: string, links: CaKeyGenerationRow['links'] = []): CaKeyGenerationRow => ({
    generation, state, keyId: 'ab'.repeat(32), keyAlgorithm: 'ECDSA', headCertificateId: `h${generation}`, headSerialNumber: '01',
    rekeyCeremonyId: null, stagedAt: null, activatedAt: null, supersededAt: null, actor: null, links,
});
const link = (kind: string, extra: Partial<{ withdrawnAt: string | null; revoked: boolean; expired: boolean }> = {}) => ({
    kind, certificateId: kind, serialNumber: '0123456789abcdef0123', subjectKeyId: 'a', signerKeyId: 'b', notBefore: '', notAfter: '', revoked: false, withdrawnAt: null, expired: false, pem: 'x', ...extra,
});

describe('the Keys panel of a CA', () => {
    it('colors each key generation by its state alone', () => {
        expect(generationBadge('Active').status).toBe('active');
        expect(generationBadge('Staged').status).toBe('pending');
        expect(generationBadge('RevocationOnly')).toEqual({ status: 'held', label: 'Revocation only' });
        expect(generationBadge('Abandoned').status).toBe('disabled');
    });

    it('says a link is withdrawn before it says revoked or expired', () => {
        expect(linkBadge(link('LinkNewWithOld', { withdrawnAt: '2027-01-01', revoked: true })).label).toBe('Withdrawn');
        expect(linkBadge(link('LinkNewWithOld', { revoked: true })).label).toBe('Revoked');
        expect(linkBadge(link('LinkNewWithOld', { expired: true })).label).toBe('Expired');
        expect(linkBadge(link('LinkNewWithOld')).status).toBe('active');
    });

    it('offers staging with no re-key under way, activation only for a staged key, and abort for either', () => {
        expect(rekeyActions([gen(1, 'Active')])).toEqual({ stage: true, activate: false, abort: false, reconcile: true });
        expect(rekeyActions([gen(1, 'Active'), gen(2, 'Pending')])).toEqual({ stage: false, activate: false, abort: true, reconcile: true });
        expect(rekeyActions([gen(1, 'Active'), gen(2, 'Staged')])).toEqual({ stage: false, activate: true, abort: true, reconcile: true });
        expect(rekeyActions([gen(1, 'RevocationOnly'), gen(2, 'Active'), gen(3, 'Abandoned')]).stage).toBe(true);
    });

    it('lists every generation\'s links and names their files by kind', () => {
        const rows = [gen(1, 'RevocationOnly', [link('LinkOldWithNew')]), gen(2, 'Active', [link('LinkNewWithOld')])];
        expect(allLinks(rows).map((l) => l.kind)).toEqual(['LinkOldWithNew', 'LinkNewWithOld']);
        expect(linkFileName({ label: 'acme root' }, link('LinkNewWithOld'))).toBe('acme-root-new-with-old-0123456789abcdef.pem');
    });

    it('bounds the link validity to one to three years and the new certificate to one to fifty', () => {
        expect(linkYearsProblem(1)).toBeNull();
        expect(linkYearsProblem(3)).toBeNull();
        expect(linkYearsProblem(4)).toContain('1 to 3');
        expect(linkYearsProblem('')).not.toBeNull();
        expect(rekeyYearsProblem(50)).toBeNull();
        expect(rekeyYearsProblem(51)).not.toBeNull();
    });

    it('reads the warnings a 409 asks to be acknowledged, and nothing from any other error', () => {
        const advisories = [{ reason: 'CaRekeyNoLinkCertificates', severity: 'warning', message: 'm' }];
        expect(advisoriesToAcknowledge({ status: 409, problem: { raw: { requiresAcknowledgement: true, advisories } } })).toEqual(advisories);
        expect(advisoriesToAcknowledge({ status: 409, problem: { raw: { advisories } } })).toEqual([]);
        expect(advisoriesToAcknowledge({ status: 400, problem: { raw: { requiresAcknowledgement: true, advisories } } })).toEqual([]);
        expect(advisoriesToAcknowledge(null)).toEqual([]);
    });

    it('keeps its notices between 20 and 40 words, in American spelling', () => {
        for (const text of [ROOT_LINKS_NOTICE, ROOT_REKEY_WARNING, RECERTIFY_NOTICE, RETIRE_KEY_WARNING]) {
            const words = text.split(/\s+/).filter(Boolean).length;
            expect(words).toBeGreaterThanOrEqual(20);
            expect(words).toBeLessThanOrEqual(40);
            expect(text).not.toMatch(/enrolment|behaviour|licence|colour/i);
        }
    });

    it('offers retirement only for a revocation-only key, and shows the last CRL of a retired key', () => {
        expect(canRetire(gen(1, 'RevocationOnly'))).toBe(true);
        for (const state of ['Active', 'Staged', 'Pending', 'Retired', 'Abandoned']) expect(canRetire(gen(1, state))).toBe(false);
        expect(finalCrlSummary({ ...gen(1, 'Retired'), finalCrlNumber: 42, finalCrlNextUpdate: null })).toBe('No. 42');
        expect(finalCrlSummary({ ...gen(1, 'RevocationOnly'), finalCrlNumber: 42 })).toBeNull();
        expect(finalCrlSummary(gen(1, 'Retired'))).toBeNull();
    });

    it('gives the last CRL\'s end as the day where the reader is, as the rest of the page does', () => {
        const zone = process.env.TZ;
        try {
            process.env.TZ = 'America/New_York';
            expect(finalCrlSummary({ ...gen(1, 'Retired'), finalCrlNumber: 42, finalCrlNextUpdate: '2031-05-06T01:08:09Z' })).toBe('No. 42, valid until May 5, 2031');
            process.env.TZ = 'UTC';
            expect(finalCrlSummary({ ...gen(1, 'Retired'), finalCrlNumber: 42, finalCrlNextUpdate: '2031-05-06T01:08:09Z' })).toBe('No. 42, valid until May 6, 2031');
        } finally {
            if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
        }
    });

    it('shows the Last CRL column only once a retired key has a last CRL', () => {
        expect(showsFinalCrlColumn([gen(1, 'Active')])).toBe(false);
        expect(showsFinalCrlColumn([gen(2, 'Active'), gen(1, 'RevocationOnly')])).toBe(false);
        expect(showsFinalCrlColumn([gen(2, 'Active'), gen(1, 'Retired')])).toBe(false);
        expect(showsFinalCrlColumn([gen(2, 'Active'), { ...gen(1, 'Retired'), finalCrlNumber: 7 }])).toBe(true);
    });

    it('counts what a retirement revokes by kind', () => {
        const c = (kind: string) => ({ certificateId: kind, serialNumber: '01', subjectDN: 'CN=x', notAfter: '', kind, reason: 'Superseded', onHold: false });
        expect(retirementCounts({ stillValid: [] })).toBe('No certificate it issued is still valid.');
        expect(retirementCounts({ stillValid: [], ownCertificates: [c('OwnCertificate')] }))
            .toBe("No certificate it issued is still valid. This CA's own certificate over the key is revoked too.");
        expect(retirementCounts({ stillValid: [c('Leaf'), c('Leaf'), c('ChildCa')] })).toBe('It revokes 2 end-entity certificates, 1 subordinate CA certificate still valid.');
        expect(retirementCounts({ stillValid: [c('Link'), c('Cross'), c('Cross')] })).toBe('It revokes 1 link certificate, 2 cross-certificates still valid.');
    });

    it('shows the system key move waiting for the restart, and never offers a Composite system key', () => {
        expect(isSystemSigningCa({ label: 'system-signing-ca' })).toBe(true);
        expect(isSystemSigningCa({ label: 'System-Signing-CA' })).toBe(true);
        expect(isSystemSigningCa({ label: 'root' })).toBe(false);
        expect(isSystemSigningCa(null)).toBe(false);
        expect(systemKeyMovePending([gen(1, 'RevocationOnly'), gen(2, 'Active')])).toBeNull();
        expect(systemKeyMovePending([{ ...gen(1, 'RevocationOnly'), isSystemKey: true }, { ...gen(2, 'Active'), nextSystemKey: true }])?.generation).toBe(2);
        expect(systemKeyMoveNotice(2)).toContain('generation 2');
        for (const a of ['ECDSA', 'RSA', 'ML-DSA-65', 'SLH-DSA-SHA2-128s']) expect(admitsSystemKey(a)).toBe(true);
        expect(admitsSystemKey('MLDSA65-ECDSA-P384-SHA512')).toBe(false);
        const words = (t: string) => t.trim().split(/\s+/).length;
        expect(words(SYSTEM_KEY_REKEY_WARNING)).toBeGreaterThanOrEqual(20);
        expect(words(SYSTEM_KEY_REKEY_WARNING)).toBeLessThanOrEqual(40);
        expect(words(systemKeyMoveNotice(2))).toBeLessThanOrEqual(40);
    });

    it('offers post-quantum keys only, first, when the scope is in PQC Only', () => {
        const values = (pqcOnly: boolean, systemCa: boolean) => rekeyAlgorithmGroups(pqcOnly, systemCa).flatMap((g) => g.options.map((o) => o.value));
        expect(values(false, false).slice(0, 3)).toEqual(['RSA', 'ECDSA', 'Ed25519']);
        const pq = values(true, false);
        expect(pq[0]).toBe('ML-DSA-44');
        for (const classical of ['RSA', 'ECDSA', 'Ed25519']) expect(pq).not.toContain(classical);
        expect(pq.some((v) => v.startsWith('SLH-DSA'))).toBe(true);
        expect(pq.some((v) => !admitsSystemKey(v))).toBe(true);
        const systemPq = values(true, true);
        expect(systemPq).toContain('ML-DSA-65');
        expect(systemPq.every(admitsSystemKey)).toBe(true);
        expect(rekeyAlgorithmUnder(true, 'ECDSA')).toBe('ML-DSA-65');
        expect(rekeyAlgorithmUnder(true, 'SLH-DSA-SHA2-128s')).toBe('SLH-DSA-SHA2-128s');
        expect(rekeyAlgorithmUnder(false, 'ECDSA')).toBe('ECDSA');
    });
});

const cross = (extra: Partial<CaCrossCertificateRow> = {}): CaCrossCertificateRow => ({
    certificateId: 'c1', serialNumber: '0123456789abcdef0123', role: 'Subject', subjectCaId: 'b', subjectCaName: 'Root B', issuerCaId: 'a', issuerCaName: 'Root A',
    subjectKeyId: 'k', signerKeyId: 's', notBefore: '', notAfter: '', revoked: false, withdrawnAt: null, expired: false, inChains: false, ceremonyId: null, pem: 'x', ...extra,
});

describe('the cross-certificates of a root', () => {
    it('says withdrawn before revoked or expired, and served otherwise', () => {
        expect(crossBadge(cross({ withdrawnAt: '2027-01-01', revoked: true })).label).toBe('Withdrawn');
        expect(crossBadge(cross({ revoked: true })).status).toBe('revoked');
        expect(crossBadge(cross({ expired: true })).label).toBe('Expired');
        expect(crossBadge(cross())).toEqual({ status: 'active', label: 'Served' });
    });

    it('names the other root where the fence admits it, and offers the in-chains switch only on the certified root', () => {
        expect(crossRoleLabel(cross())).toBe("This root's key, certified by Root A");
        expect(crossRoleLabel(cross({ issuerCaName: null }))).toContain('another space');
        expect(crossRoleLabel(cross({ role: 'Issuer' }))).toBe("Root B's key, certified by this root");
        expect(canSetCrossInChains(cross())).toBe(true);
        expect(canSetCrossInChains(cross({ role: 'Issuer' }))).toBe(false);
        expect(canSetCrossInChains(cross({ withdrawnAt: '2027-01-01' }))).toBe(false);
        expect(crossFileName({ label: 'root b' }, cross())).toBe('root-b-cross-certified-0123456789abcdef.pem');
        expect(crossFileName({ label: 'root-a' }, cross({ role: 'Issuer' }))).toBe('root-a-cross-signed-0123456789abcdef.pem');
    });

    it('bounds the validity and the path lengths, a blank path length taking the default', () => {
        expect(crossYearsProblem(3)).toBeNull();
        expect(crossYearsProblem(0)).not.toBeNull();
        expect(crossYearsProblem(11)).not.toBeNull();
        expect(crossYearsProblem('')).not.toBeNull();
        expect(crossPathLengthProblem('')).toBeNull();
        expect(crossPathLengthProblem(0)).toBeNull();
        expect(crossPathLengthProblem(16)).toBeNull();
        expect(crossPathLengthProblem(17)).not.toBeNull();
    });

    it('keeps its notice and warning to 20 to 40 words', () => {
        const words = (t: string) => t.trim().split(/\s+/).length;
        for (const text of [CROSS_CERTIFICATES_NOTICE, CROSS_CERTIFY_WARNING]) {
            expect(words(text)).toBeGreaterThanOrEqual(20);
            expect(words(text)).toBeLessThanOrEqual(40);
        }
    });
});

describe('old chains below a retired key', () => {
    const words = (text: string) => text.trim().split(/\s+/).length;
    const cert = (validBelow?: number) => ({ certificateId: 'c', serialNumber: '01', subjectDN: 'CN=x', notAfter: '', kind: 'ChildCa', reason: 'CessationOfOperation', onHold: false, validBelow });

    it('takes the plan total, else sums the certificates', () => {
        expect(retirementValidBelow({ stillValid: [cert(2)], validBelow: 5 })).toBe(5);
        expect(retirementValidBelow({ stillValid: [cert(2), cert(3), cert()] })).toBe(5);
        expect(retirementValidBelow({ stillValid: [] })).toBe(0);
    });

    it('keeps Retire disabled while something blocks or old chains are unacknowledged', () => {
        expect(retireDisabled({ stillValid: [], validBelow: 0, blocking: [] }, false)).toBe(false);
        expect(retireDisabled({ stillValid: [], validBelow: 0, blocking: ['child'] }, true)).toBe(true);
        expect(retireDisabled({ stillValid: [], validBelow: 3, blocking: [] }, false)).toBe(true);
        expect(retireDisabled({ stillValid: [], validBelow: 3, blocking: [] }, true)).toBe(false);
        expect(retireDisabled({ stillValid: [], validBelow: 3, blocking: ['child'] }, true)).toBe(true);
    });

    it('sends the acknowledgment only when there are old chains and it was given', () => {
        expect(retireRequestBody({ stillValid: [], validBelow: 3 }, true)).toEqual({ acknowledgeOldChains: true });
        expect(retireRequestBody({ stillValid: [], validBelow: 3 }, false)).toEqual({ acknowledgeOldChains: false });
        expect(retireRequestBody({ stillValid: [], validBelow: 0 }, true)).toEqual({ acknowledgeOldChains: false });
    });

    it('warns with the count in 20 to 40 words', () => {
        for (const count of [1, 1234]) {
            const text = oldChainsWarning(count);
            expect(text).toContain(String(count));
            expect(words(text)).toBeGreaterThanOrEqual(20);
            expect(words(text)).toBeLessThanOrEqual(40);
        }
        expect(oldChainsWarning(1)).toContain('1 certificate issued');
        expect(OLD_CHAINS_ACKNOWLEDGE).toMatch(/stop validating/);
    });

    it('shows the count a ceremony carries and whether it was acknowledged', () => {
        expect(retireCeremonyOldChains(0, true, 'alice')).toBeNull();
        expect(retireCeremonyOldChains(undefined, undefined, 'alice')).toBeNull();
        const yes = retireCeremonyOldChains(7, true, 'alice')!;
        expect(yes).toMatchObject({ count: '7', acknowledged: true });
        expect(yes.acknowledgment).toContain('alice');
        const no = retireCeremonyOldChains('2', false, null)!;
        expect(no).toMatchObject({ count: '2', acknowledged: false });
        expect(no.acknowledgment).toMatch(/refused/);
    });
});
