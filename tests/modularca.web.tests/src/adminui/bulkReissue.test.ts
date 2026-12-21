import { describe, expect, it } from 'vitest';
import type { BulkReissueView } from '@shared/generated';
import {
    HEAVY_RUN_CERTIFICATES, LEFT_TO_CLIENT_REASONS, PACE_DEFAULT, REASONS, TEXT, bulkReissueUnavailable, canCancel, canRun, cancelLabel, cannotRunBecause,
    durationText, emptyForm, filtersText, formProblem, isHeavyRun, isInProgress, mayBulkReissue, outcomeRows, planRequest, progress, reasonRows, reasonText,
    runLabel, stateBadge, targetCaChoices, wordCount,
} from '@adminui/pages/bulkReissue';

const ca = (id: string, over: Record<string, unknown> = {}) => ({
    id, label: id, name: id.toUpperCase(), isSshCa: false, spaceId: 's1', spaceName: 'One', spaceSlug: 'one', capabilities: ['ca.manage', 'cert.view'], ...over,
});
const caps = (...cas: ReturnType<typeof ca>[]) => ({ system: [], cas, spaces: [] }) as any;

const view = (over: Partial<BulkReissueView> = {}): BulkReissueView => ({
    id: 'p1', sourceCaId: 'old', sourceCaName: 'Old CA', targetCaId: 'new', targetCaName: 'New CA', filters: {},
    revokeSuperseded: false, notifyHolders: false, certificatesPerMinute: 600, state: 'Planned',
    selected: 10, wouldReissue: 6, refused: 3, leftToClient: 1, reissued: 0, runRefused: 0, skipped: 0, failed: 0, remaining: 0,
    createdAt: '2027-01-10T08:00:00Z', runnableUntil: '2027-01-17T08:00:00Z', ...over,
});

describe('who is offered a bulk reissue, and of which CA', () => {
    it('needs ca.manage on the CA itself', () => {
        expect(mayBulkReissue(caps(ca('old')), 'old')).toBe(true);
        expect(mayBulkReissue(caps(ca('old', { capabilities: ['cert.revoke', 'cert.view'] })), 'old')).toBe(false);
        expect(mayBulkReissue(caps(ca('other')), 'old')).toBe(false);
        expect(mayBulkReissue(null, 'old')).toBe(false);
    });

    it('is not offered for a CA with no certificate or for the system signing CA', () => {
        expect(bulkReissueUnavailable({ id: 'x' })).toContain('no certificate');
        expect(bulkReissueUnavailable({ id: 'x', label: 'System-Signing-CA', certificate: {} })).toContain('system signing CA');
        expect(bulkReissueUnavailable({ id: 'x', label: 'issuing', certificate: {} })).toBeNull();
    });

    it('offers as targets only X.509 CAs of the same space that the caller administers', () => {
        const all = caps(
            ca('old'),
            ca('new'),
            ca('elsewhere', { spaceId: 's2' }),
            ca('instance', { spaceId: null }),
            ca('ssh', { isSshCa: true }),
            ca('viewer', { capabilities: ['cert.view', 'cert.revoke'] }),
            ca('system-signing-ca'),
            ca('another'),
        );
        expect(targetCaChoices(all, 'old').map((c) => c.id)).toEqual(['another', 'new']);
        expect(targetCaChoices(all, 'instance')).toEqual([]);
        expect(targetCaChoices(all, 'unknown')).toEqual([]);
        expect(targetCaChoices(null, 'old')).toEqual([]);
    });

    it('offers an instance CA only other instance CAs', () => {
        const all = caps(ca('a', { spaceId: null }), ca('b', { spaceId: null }), ca('c'));
        expect(targetCaChoices(all, 'a').map((c) => c.id)).toEqual(['b']);
    });
});

describe('the plan form', () => {
    it('opens on this CA with every live certificate, nothing revoked and nobody notified', () => {
        const form = emptyForm();
        expect(formProblem(form)).toBeNull();
        expect(planRequest(form)).toEqual({
            targetCaId: null, targetSigningProfileId: null, filters: null, revokeSuperseded: false, notifyHolders: false, certificatesPerMinute: PACE_DEFAULT,
        });
    });

    it('sends only the filters that were set, dates as the start of the day in UTC', () => {
        const request = planRequest({
            ...emptyForm(), targetCaId: 'new', targetSigningProfileId: 'sp', certProfileIds: ['p1'], expiresBefore: '2028-01-01', expiresAfter: '2027-06-01',
            keyFamily: 'classical', keyAlgorithm: ' RSA ', revokeSuperseded: true, notifyHolders: true, certificatesPerMinute: 60,
        });
        expect(request).toEqual({
            targetCaId: 'new', targetSigningProfileId: 'sp',
            filters: { certProfileIds: ['p1'], expiresBefore: '2028-01-01T00:00:00Z', expiresAfter: '2027-06-01T00:00:00Z', keyFamily: 'classical', keyAlgorithm: 'RSA' },
            revokeSuperseded: true, notifyHolders: true, certificatesPerMinute: 60,
        });
    });

    it('names no signing profile for the same CA', () => {
        expect(planRequest({ ...emptyForm(), targetSigningProfileId: 'sp' }).targetSigningProfileId).toBeNull();
    });

    it('refuses a pace outside its bounds, dates the wrong way round and a target with several signing profiles and none chosen', () => {
        expect(formProblem({ ...emptyForm(), certificatesPerMinute: 0 })).toContain('from 1 to 6000');
        expect(formProblem({ ...emptyForm(), certificatesPerMinute: 6001 })).toContain('from 1 to 6000');
        expect(formProblem({ ...emptyForm(), certificatesPerMinute: '' })).toContain('from 1 to 6000');
        expect(formProblem({ ...emptyForm(), expiresBefore: '2027-01-01', expiresAfter: '2027-01-01' })).toContain('earlier');
        expect(formProblem({ ...emptyForm(), targetCaId: 'new' }, 2)).toContain('more than one signing profile');
        expect(formProblem({ ...emptyForm(), targetCaId: 'new', targetSigningProfileId: 'sp' }, 2)).toBeNull();
        expect(formProblem({ ...emptyForm(), targetCaId: 'new' }, 1)).toBeNull();
        expect(formProblem(emptyForm(), 3)).toBeNull();
    });

    it('says what a plan selected', () => {
        expect(filtersText(null)).toBe('Every live certificate');
        expect(filtersText({})).toBe('Every live certificate');
        expect(filtersText({ certProfileIds: ['p1'], expiresBefore: '2028-01-01T00:00:00Z', keyFamily: 'postQuantum', keyAlgorithm: 'ML-DSA-65' }, () => 'TLS Server'))
            .toBe('Live certificates: profile TLS Server; expiring before 2028-01-01; post-quantum keys; key algorithm ML-DSA-65');
    });
});

describe('reasons and outcomes', () => {
    it('has words for every reason the server names, and the three that leave a certificate to its client', () => {
        const serverReasons = [
            'RequiresApproval', 'KeyNotAllowed', 'KeyCompromised', 'AlgorithmPolicy', 'NameConstraints', 'PqcOnly', 'DifferentSpace', 'ProfileNotAtTarget', 'RequestProfile',
            'CaOrInfrastructure', 'NoStoredRequest', 'Quota', 'ProfileUseDenied', 'Retired', 'TargetCaUnusable', 'Other',
            'EnrolledByProtocol', 'SignInCredential', 'NoHolderAccount', 'Revoked', 'Expired', 'AlreadyReissued', 'PredecessorNotRevoked', 'Error',
        ];
        expect(Object.keys(REASONS)).toEqual(serverReasons);
        for (const reason of serverReasons) {
            expect(REASONS[reason].label.length, reason).toBeGreaterThan(0);
            expect(REASONS[reason].meaning.length, reason).toBeGreaterThan(0);
        }
        expect(LEFT_TO_CLIENT_REASONS).toEqual(['EnrolledByProtocol', 'SignInCredential', 'NoHolderAccount']);
        expect(reasonText('SomethingNew')).toEqual({ label: 'SomethingNew', meaning: '' });
    });

    it('lists the reasons of a plan in a fixed order, zeros left out, unknown names last', () => {
        const rows = reasonRows({ byOutcome: {}, byProfile: [], signingProfileIds: [], byReason: { NoHolderAccount: 2, Zzz: 1, KeyNotAllowed: 3, Quota: 0 } });
        expect(rows.map((r) => [r.reason, r.count, r.leftToClient])).toEqual([['KeyNotAllowed', 3, false], ['NoHolderAccount', 2, true], ['Zzz', 1, false]]);
        expect(reasonRows(null)).toEqual([]);
    });

    it('lists the outcomes of a report in a fixed order', () => {
        const rows = outcomeRows({ byReason: {}, byProfile: [], signingProfileIds: [], byOutcome: { NotReached: 2, Reissued: 5, Skipped: 1, Refused: 0 } });
        expect(rows.map((r) => [r.label, r.count])).toEqual([['Reissued', 5], ['Skipped', 1], ['Not reached', 2]]);
    });
});

describe('a plan and its run', () => {
    it('shows each state as a word and a status color', () => {
        expect(['Planning', 'Planned', 'Running', 'Canceling', 'Completed', 'Canceled', 'Failed'].map((s) => stateBadge(s).status))
            .toEqual(['pending', 'disabled', 'pending', 'held', 'active', 'disabled', 'revoked']);
        expect(stateBadge('Later')).toEqual({ status: 'disabled', label: 'Later' });
    });

    it('keeps asking while a plan is computed or a run is under way, and not after', () => {
        expect(['Planning', 'Running', 'Canceling'].every((state) => isInProgress({ state }))).toBe(true);
        expect(['Planned', 'Completed', 'Canceled', 'Failed'].some((state) => isInProgress({ state }))).toBe(false);
        expect(isInProgress(null)).toBe(false);
    });

    it('can be run when it is complete, has something to reissue and is not too old', () => {
        const now = new Date('2027-01-12T00:00:00Z');
        expect(canRun(view(), now)).toBe(true);
        expect(cannotRunBecause(view(), now)).toBeNull();
        expect(canRun(view({ wouldReissue: 0 }), now)).toBe(false);
        expect(cannotRunBecause(view({ wouldReissue: 0 }), now)).toContain('no certificate');
        expect(canRun(view(), new Date('2027-01-18T00:00:00Z'))).toBe(false);
        expect(cannotRunBecause(view(), new Date('2027-01-18T00:00:00Z'))).toContain('seven days');
        expect(canRun(view({ state: 'Planning' }), now)).toBe(false);
        expect(cannotRunBecause(view({ state: 'Running' }), now)).toBeNull();
    });

    it('offers a discard for a plan and a cancel for a run, and neither once it has ended', () => {
        expect(['Planning', 'Planned', 'Running'].every((state) => canCancel({ state }))).toBe(true);
        expect(['Canceling', 'Completed', 'Canceled', 'Failed'].some((state) => canCancel({ state }))).toBe(false);
        expect(cancelLabel({ state: 'Running' })).toBe('Cancel run');
        expect(cancelLabel({ state: 'Planned' })).toBe('Discard plan');
    });

    it('counts progress over what the plan would reissue', () => {
        expect(progress(view({ state: 'Running', reissued: 2, runRefused: 1, skipped: 1, failed: 0 }))).toEqual({ done: 4, total: 6, percent: 66 });
        expect(progress(view({ wouldReissue: 0 }))).toEqual({ done: 0, total: 0, percent: 0 });
    });

    it('marks a run of a thousand certificates or one under an SLH-DSA "S" CA as high compute', () => {
        expect(isHeavyRun(view())).toBe(false);
        expect(runLabel(view(), 'ML-DSA-65')).toBe('Run');
        expect(isHeavyRun(view({ wouldReissue: HEAVY_RUN_CERTIFICATES }))).toBe(true);
        expect(runLabel(view({ wouldReissue: HEAVY_RUN_CERTIFICATES }))).toBe('Run (high compute)');
        expect(runLabel(view(), 'SLH-DSA-SHA2-192S')).toBe('Run (high compute)');
        expect(isHeavyRun(view(), 'SLH-DSA-SHA2-192F')).toBe(false);
    });

    it('says how long a run takes at its pace', () => {
        expect(durationText(1, 600)).toBe('about 1 minute');
        expect(durationText(6000, 600)).toBe('about 10 minutes');
        expect(durationText(100000, 600)).toBe('about 3 hours');
        expect(durationText(1000000, 600)).toBe('about 28 hours');
        expect(durationText(1000000, 60)).toBe('about 12 days');
    });
});

describe('what the panel says', () => {
    it('keeps every notice within forty words', () => {
        const notices = [
            TEXT.planNotice, TEXT.leftToClient, TEXT.revokeWarning, TEXT.heavyWarning(1000000, 6000), TEXT.running, TEXT.canceling,
            TEXT.planning(123456), TEXT.failed,
        ];
        for (const notice of notices) expect(wordCount(notice), notice).toBeLessThanOrEqual(40);
        for (const notice of [TEXT.planNotice, TEXT.leftToClient, TEXT.revokeWarning, TEXT.heavyWarning(1000, 600), TEXT.running])
            expect(wordCount(notice), notice).toBeGreaterThanOrEqual(20);
    });

    it('asks before a run with what will happen to the replaced certificates and the holders', () => {
        expect(TEXT.confirmRun(view())).toBe('Reissue 6 certificates of “Old CA” under “New CA”?');
        expect(TEXT.confirmRun(view({ wouldReissue: 1 }))).toContain('1 certificate of');
        expect(TEXT.confirmRunDetail(view())).toContain('stay valid until they expire');
        expect(TEXT.confirmRunDetail(view())).toContain('No holder is notified');
        expect(TEXT.confirmRunDetail(view({ revokeSuperseded: true, notifyHolders: true }))).toContain('revoked as Superseded');
        expect(TEXT.confirmRunDetail(view({ revokeSuperseded: true, notifyHolders: true }))).toContain('one e-mail');
    });

    it('uses American spelling', () => {
        const all = JSON.stringify([TEXT, REASONS, TEXT.heavyWarning(1, 1), TEXT.planning(1), TEXT.confirmRunDetail(view())]);
        expect(all).not.toMatch(/enrolment|behaviour|licence|colour|cancell|authoris|organis|recognis/i);
    });
});
