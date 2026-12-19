import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    FAMILY_LABELS, ceremoniesQuery, ceremonyFamily, ceremonyStatusBadge, emptyText, executeStepText, familyOptions, isOpenCeremony, operationName,
    privilegedAccountsSentence, readCeremoniesPage, requirementNotice, requirementPath, requirementSpaceId, waitingOn, type CeremonyRequirement, type CeremonyRow,
    type CeremonyViewer,
} from '@adminui/pages/ceremoniesPage';
import type { Notice } from '@shared/notifications/notice';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');
const words = (n: Notice) => [n.title, n.detail].join(' ').split(/\s+/).filter(Boolean).length;
const row = (over: Partial<CeremonyRow> = {}): CeremonyRow => ({ id: 'c1', status: 'Pending', requiredApprovals: 2, currentApprovals: 0, ...over });

/**
 * The Ceremonies page: its own status colors, plain type names, what each ceremony waits on, the
 * server's paging, and what it says when key ceremonies are off for the scope in the top bar.
 */
describe('ceremony statuses', () => {
    it('have colors of their own: blue waiting, amber to execute, green done, red refused, gray closed', () => {
        expect(ceremonyStatusBadge('Pending')).toEqual({ tone: 'pending', label: 'Pending' });
        expect(ceremonyStatusBadge('Approved')).toEqual({ tone: 'held', label: 'Approved' });
        expect(ceremonyStatusBadge('Executed')).toEqual({ tone: 'active', label: 'Executed' });
        expect(ceremonyStatusBadge('Rejected')).toEqual({ tone: 'revoked', label: 'Rejected' });
        expect(ceremonyStatusBadge('Cancelled')).toEqual({ tone: 'disabled', label: 'Canceled' });
        expect(ceremonyStatusBadge('Expired')).toEqual({ tone: 'disabled', label: 'Expired' });
    });

    it('count as open only while pending or approved, when the expiry matters', () => {
        expect(['Pending', 'Approved'].every(isOpenCeremony)).toBe(true);
        expect(['Executed', 'Rejected', 'Cancelled', 'Expired'].some(isOpenCeremony)).toBe(false);
    });
});

describe('ceremony names', () => {
    it('files each ceremony under one of three plainly named types', () => {
        expect(ceremonyFamily({ operationType: 'CreateRootCA' })).toBe('CaCreation');
        expect(ceremonyFamily({ ceremonyType: 'InstancePolicyChange', operationType: 'InstancePolicyChange' })).toBe('PolicyChange');
        expect(ceremonyFamily({ operationType: 'SpacePolicyChange' })).toBe('PolicyChange');
        expect(ceremonyFamily({ operationType: 'ControlledUserChange' })).toBe('ControlledUserChange');
        expect(FAMILY_LABELS).toEqual({ CaCreation: 'CA', PolicyChange: 'Security settings', ControlledUserChange: 'Privileged accounts' });
    });

    it('titles the drawer with what the ceremony does, never its description', () => {
        expect(operationName({ operationType: 'CreateIntermediateCA' })).toBe('Create an intermediate CA');
        expect(operationName({ operationType: 'RekeyCa' })).toBe('Re-key a CA');
        expect(operationName({ operationType: 'ControlledUserChange' }, 'ResetMfa')).toBe("Reset a privileged account's MFA");
        expect(operationName({ operationType: 'ControlledUserChange' })).toBe('Change a privileged account');
        expect(operationName({ operationType: 'SomeNewThing' })).toBe('Some New Thing');
    });
});

describe('what a ceremony waits on', () => {
    it('says how many approvers are still needed, or that it waits for the caller', () => {
        expect(waitingOn(row({ approvalsStillNeeded: 1 }))).toEqual({ text: 'Waiting for 1 more approver', warn: false });
        expect(waitingOn(row({ requiredApprovals: 3, currentApprovals: 1 }))?.text).toBe('Waiting for 2 more approvers');
        expect(waitingOn(row({ canApprove: true }))?.text).toBe('Waiting for your approval');
    });

    it('warns when nobody, or too few, can approve it', () => {
        expect(waitingOn(row({ quorumReachable: false, eligibleApprovers: 0 }))).toEqual({ text: 'Nobody can approve this', warn: true });
        expect(waitingOn(row({ quorumReachable: false, eligibleApprovers: 1, approvalsStillNeeded: 2 }))?.warn).toBe(true);
    });

    it('says an approved ceremony still has to be executed, and nothing for a closed one', () => {
        expect(waitingOn(row({ status: 'Approved' }))?.text).toBe('Approved: waiting to be executed');
        expect(waitingOn(row({ status: 'Approved', canExecute: true }))?.text).toBe('Approved: you can execute it');
        expect(waitingOn(row({ status: 'Executed' }))).toBeNull();
        expect(executeStepText(row({ status: 'Approved', expiresAt: '2026-12-20T00:00:00Z' }), () => 'Dec 20')).toContain('Executing is a separate step');
        expect(executeStepText(row({ status: 'Approved', expiresAt: '2026-12-20T00:00:00Z' }), () => 'Dec 20')).toContain('by Dec 20');
    });
});

describe('the list, paged on the server', () => {
    it('asks for one page of one view, and a type only when one is chosen', () => {
        expect(ceremoniesQuery({ page: 2, pageSize: 25, view: 'mine', family: 'all' })).toBe('page=2&pageSize=25&view=mine');
        expect(ceremoniesQuery({ page: 0, pageSize: 50, view: 'all', family: 'PolicyChange' })).toBe('page=1&pageSize=50&view=all&family=PolicyChange');
    });

    it("reads the server's counts, and a bare array as one page", () => {
        const page = readCeremoniesPage({ items: [row()], totalCount: 40, counts: { needsMyAction: 2, pending: 3, all: 40 } });
        expect(page.totalCount).toBe(40);
        expect(page.counts).toEqual({ needsMyAction: 2, pending: 3, all: 40 });
        expect(readCeremoniesPage([row(), row({ id: 'c2', status: 'Executed' })]).counts).toEqual({ needsMyAction: 0, pending: 1, all: 2 });
        expect(readCeremoniesPage(null)).toEqual({ items: [], totalCount: 0, counts: { needsMyAction: 0, pending: 0, all: 0 }, viewer: null });
        expect(emptyText('mine')).toBe('Nothing needs your action right now.');
    });

    it('opens a linked ceremony by id whatever the page shows, and acts on it from the drawer, not a toolbar', () => {
        const page = source('pages/Ceremonies.tsx');
        expect(page).toContain('`/api/v1/admin/ceremonies?${query}`');
        expect(page).toContain('apiGet<any>(`/api/v1/admin/ceremonies/${encodeURIComponent(openId)}`)');
        expect(page).toContain('footer={drawerFooter}');
        expect(page).not.toContain('bulkActions');
        expect(page).not.toContain('selectable');
        expect(page).not.toContain('Select this ceremony in the table');
        // The explanation of how ceremonies start shows only while there are none.
        expect(page).toContain('counts?.all === 0');
    });
});

describe('when key ceremonies are off', () => {
    const req = (over: Partial<CeremonyRequirement> = {}): CeremonyRequirement => ({
        scope: 'instance', spaceId: null, spaceName: null, requireKeyCeremony: false, requiredApprovals: 1, eligibleApprovers: null, canChange: false, ...over,
    });

    it('reads the scope in the top bar: a space, the space of a CA, else the instance', () => {
        expect(requirementSpaceId({ kind: 'space', spaceId: 's1' })).toBe('s1');
        expect(requirementSpaceId({ kind: 'ca', spaceId: 's2' })).toBe('s2');
        expect(requirementSpaceId({ kind: 'ca', spaceId: null })).toBeNull();
        expect(requirementSpaceId({ kind: 'all' })).toBeNull();
        expect(requirementPath(null)).toBe('/api/v1/admin/ceremonies/requirement');
        expect(requirementPath('s1')).toBe('/api/v1/admin/ceremonies/requirement/s1');
    });

    it('says so in a cyan notice, with the settings link only for who may change them', () => {
        const off = requirementNotice(req())!;
        expect(off.notice.severity).toBe('info');
        expect(off.notice.title).toBe('Key ceremonies are off for the instance');
        expect(off.link).toBeNull();
        expect(off.notice.detail).toContain('A system administrator can change this.');

        const admin = requirementNotice(req({ scope: 'space', spaceId: 's1', spaceName: 'Lab', canChange: true }))!;
        expect(admin.notice.title).toBe('Key ceremonies are off for space Lab');
        expect(admin.link?.to).toBe('/spaces/s1#key-ceremonies');
        expect(requirementNotice(req({ canChange: true }))!.link?.to).toBe('/spaces#key-ceremonies');
    });

    it('warns in amber when they are on and too few others could approve, and is quiet otherwise', () => {
        const alone = requirementNotice(req({ requireKeyCeremony: true, eligibleApprovers: 0, canChange: true }))!;
        expect(alone.notice.severity).toBe('warning');
        expect(alone.notice.detail).toContain('No other administrator can approve one');
        expect(requirementNotice(req({ requireKeyCeremony: true, requiredApprovals: 3, eligibleApprovers: 1, canChange: true }))!.notice.detail).toContain('only 1 other administrator');
        expect(requirementNotice(req({ requireKeyCeremony: true, requiredApprovals: 2, eligibleApprovers: 2, canChange: true }))).toBeNull();
        // A viewer who is not told the count gets no claim about it.
        expect(requirementNotice(req({ requireKeyCeremony: true }))).toBeNull();
        expect(requirementNotice(null)).toBeNull();
    });

    it('keeps every notice to 20 to 40 words', () => {
        const notices = [
            requirementNotice(req())!, requirementNotice(req({ canChange: true }))!,
            requirementNotice(req({ scope: 'space', spaceId: 's', spaceName: 'Engineering Lab' }))!,
            requirementNotice(req({ requireKeyCeremony: true, eligibleApprovers: 0, canChange: true }))!,
            requirementNotice(req({ requireKeyCeremony: true, requiredApprovals: 3, eligibleApprovers: 2, canChange: true }))!,
        ];
        for (const n of notices) {
            expect(words(n.notice), n.notice.title).toBeGreaterThanOrEqual(20);
            expect(words(n.notice), n.notice.title).toBeLessThanOrEqual(40);
        }
    });
});

describe('the one notice above the list', () => {
    const req = (over: Partial<CeremonyRequirement> = {}): CeremonyRequirement => ({
        scope: 'instance', spaceId: null, spaceName: null, requireKeyCeremony: true, requiredApprovals: 1, eligibleApprovers: 2, canChange: true,
        callerIsSuper: false, privilegedApprovers: 1, privilegedRequiredApprovals: 1, ...over,
    });
    const alone = { privilegedApprovers: 0 };

    it('with key ceremonies off, leaves CA actions out of what still starts a ceremony', () => {
        const off = requirementNotice(req({ requireKeyCeremony: false }), true)!;
        expect(off.notice.detail).toContain('Creating, revoking or deleting one of its CAs starts no ceremony.');
        expect(off.notice.detail).toContain('Changing security settings or a privileged account still starts one.');
        expect(off.notice.detail).not.toMatch(/deleting a CA, or/);
        // A system-super's own changes open no ceremony at all.
        expect(requirementNotice(req({ requireKeyCeremony: false, callerIsSuper: true }))!.notice.detail).toContain('apply at once too');
    });

    it('explains how ceremonies start only while the list is empty, with the settings as its action', () => {
        expect(requirementNotice(req(), false)).toBeNull();
        const empty = requirementNotice(req(), true)!;
        expect(empty.notice.severity).toBe('info');
        expect(empty.notice.detail).toContain('creating, revoking or deleting a CA');
        expect(empty.link?.label).toBe('Key ceremony settings');
        expect(requirementNotice(null, true)!.link).toBeNull();
    });

    it('says in one sentence what a single administrator\'s privileged-account change does', () => {
        expect(privilegedAccountsSentence(req())).toBeNull();
        expect(privilegedAccountsSentence(req({ privilegedApprovers: null }))).toBeNull();
        expect(privilegedAccountsSentence(req({ privilegedApprovers: 1, privilegedRequiredApprovals: 2 }))).toContain('so they may be refused');
        expect(privilegedAccountsSentence(req({ ...alone, callerIsSuper: true }))).toContain('apply at once');
        // Shown even when the list is not empty, joined to whichever notice applies.
        expect(requirementNotice(req(alone), false)!.notice.detail).toContain('so they may be refused');
        expect(requirementNotice(req({ ...alone, requireKeyCeremony: false, callerIsSuper: true }))!.notice.detail).toContain('apply at once');
        expect(requirementNotice(req({ ...alone, eligibleApprovers: 0 }))!.notice.detail).toContain('privileged-account changes may be refused too');
        expect(requirementNotice(req({ ...alone, eligibleApprovers: 0, callerIsSuper: true }))!.notice.detail).toContain('privileged-account changes apply at once');
    });

    it('never states an outcome for a non-super\'s privileged-account change, which depends on who it is about', () => {
        // The count is the guard's function with no target at the system-admin tier: an upper bound.
        const sentence = privilegedAccountsSentence(req(alone))!;
        expect(sentence).toContain('besides you and the account changed, who outranks or equals it');
        expect(sentence).toContain('may be refused');
        const unconditional = /\b(is|are) refused\b|refused until|cannot be approved|no other administrator could approve/i;
        for (const n of [
            requirementNotice(req(alone), false)!, requirementNotice(req(alone), true)!,
            requirementNotice(req({ ...alone, requireKeyCeremony: false }))!,
        ]) expect(n.notice.detail).not.toMatch(unconditional);
        // The amber CA warning is about CA ceremonies, whose approvers do not depend on a target.
        const warning = requirementNotice(req({ ...alone, eligibleApprovers: 0 }))!.notice.detail!;
        expect(warning.replace('a CA change there is refused', '')).not.toMatch(unconditional);
    });

    it('keeps every combination to 20 to 40 words', () => {
        const notices = [false, true].flatMap((callerIsSuper) => [
            requirementNotice(req({ ...alone, callerIsSuper, requireKeyCeremony: false }))!,
            requirementNotice(req({ ...alone, callerIsSuper, eligibleApprovers: 0 }))!,
            requirementNotice(req({ ...alone, callerIsSuper, requiredApprovals: 3, eligibleApprovers: 2 }))!,
            requirementNotice(req({ ...alone, callerIsSuper }), true)!,
            requirementNotice(req({ callerIsSuper, requireKeyCeremony: false }))!,
            requirementNotice(req({ callerIsSuper }), true)!,
        ]);
        for (const n of notices) {
            expect(words(n.notice), n.notice.detail).toBeGreaterThanOrEqual(20);
            expect(words(n.notice), n.notice.detail).toBeLessThanOrEqual(40);
        }
    });

    it('is drawn as one notice with its action, and the views as underlined tabs', () => {
        const page = source('pages/Ceremonies.tsx');
        expect(page).toContain('requirementNotice(requirement, counts?.all === 0 && !error, viewer)');
        expect(page).not.toContain('A ceremony starts by itself when');
        expect(page).toContain('className="tab-strip" role="tablist"');
        expect(page).not.toContain('bg-accent text-on-accent border-accent');
    });
});

describe('what this viewer can be asked to do', () => {
    const req = (over: Partial<CeremonyRequirement> = {}): CeremonyRequirement => ({
        scope: 'space', spaceId: 's1', spaceName: 'Lab', requireKeyCeremony: false, requiredApprovals: 1, eligibleApprovers: null, canChange: false, ...over,
    });
    // Since 2026-12-18 an operator approves no account change, and an operator of one CA that CA's key ceremonies.
    const operator: CeremonyViewer = { families: ['CaCreation', 'PolicyChange'], approves: ['CaCreation'], cas: [], reach: null };
    const caOperator: CeremonyViewer = { families: ['CaCreation'], approves: ['CaCreation'], cas: ['CA3 Issuing CA'], reach: null };
    const nothing: CeremonyViewer = { families: [], approves: [], cas: [], reach: null };
    const spaceAdmin: CeremonyViewer = { families: ['CaCreation', 'PolicyChange', 'ControlledUserChange'], approves: ['CaCreation', 'PolicyChange', 'ControlledUserChange'], cas: [], reach: 'admin' };
    const spaceManager: CeremonyViewer = { families: ['CaCreation', 'PolicyChange', 'ControlledUserChange'], approves: ['CaCreation', 'ControlledUserChange'], cas: [], reach: 'manager' };

    it('reads the kinds from the list, and offers every kind when the server does not say', () => {
        expect(readCeremoniesPage({ items: [], viewer: { families: ['ControlledUserChange', 'Bogus'], approves: [], cas: ['a1', 3], reach: 'operator' } }).viewer)
            .toEqual({ families: ['ControlledUserChange'], approves: [], cas: ['a1'], reach: null });
        expect(readCeremoniesPage({ items: [] }).viewer).toBeNull();
        expect(familyOptions(null).map((o) => o.value)).toEqual(['all', 'CaCreation', 'PolicyChange', 'ControlledUserChange']);
        // No "Privileged accounts" for an operator, who can neither see nor approve one.
        expect(familyOptions(operator).map((o) => o.value)).toEqual(['all', 'CaCreation', 'PolicyChange']);
        expect(familyOptions(caOperator).map((o) => o.value)).toEqual(['all', 'CaCreation']);
        expect(familyOptions(nothing).map((o) => o.value)).toEqual(['all']);
    });

    it('tells an operator with key ceremonies off that nothing needs them, naming no security-settings or account change', () => {
        const off = requirementNotice(req(), false, operator)!;
        expect(off.notice.severity).toBe('info');
        expect(off.notice.title).toBe('Key ceremonies are off for space Lab');
        expect(off.notice.detail).toBe('No change to its CAs needs your approval while they are off. A system administrator can change this.');
        expect(off.notice.detail).not.toMatch(/creating, revoking or deleting|security.settings|account/i);
        expect(off.link).toBeNull();
        // Whatever the list holds, as the administrators' notice does.
        expect(requirementNotice(req(), true, operator)!.notice.title).toBe('Key ceremonies are off for space Lab');
    });

    it('tells an operator with key ceremonies on that they may be asked to approve a CA change, while the list is empty', () => {
        expect(requirementNotice(req({ requireKeyCeremony: true }), false, operator)).toBeNull();
        const on = requirementNotice(req({ requireKeyCeremony: true }), true, operator)!;
        expect(on.notice.title).toBe('Key ceremonies are on for space Lab');
        expect(on.notice.detail).toBe('You may be asked to approve key ceremonies for the CAs here, such as creating, renewing, re-keying or revoking one.');
        expect(on.notice.detail).not.toMatch(/security.settings|account/i);
    });

    it('tells an operator of one CA that they may be asked to approve key ceremonies for that CA, by its display name', () => {
        const on = requirementNotice(req({ requireKeyCeremony: true }), true, caOperator)!;
        expect(on.notice.title).toBe('Key ceremonies are on for space Lab');
        expect(on.notice.detail).toBe('You may be asked to approve key ceremonies for CA3 Issuing CA, such as renewing, re-keying or revoking it or creating a CA under it.');
        const off = requirementNotice(req(), false, caOperator)!;
        expect(off.notice.detail).toContain('No change to its CAs needs your approval while they are off.');
        // Refused the requirement (an instance CA's operator), it still reads what it may approve.
        expect(requirementNotice(null, true, caOperator)!.notice.detail).toContain('key ceremonies for CA3 Issuing CA');
        expect(requirementNotice(null, false, caOperator)).toBeNull();
        expect(requirementNotice(null, true, nothing)!.notice.detail).toContain('You are not asked to approve any ceremony here.');
    });

    it('words a manager\'s account approvals as their own scope\'s managers and operators', () => {
        expect(requirementNotice(req(), false, spaceManager)!.notice.detail)
            .toContain("You may still be asked to approve a change to another account's manager or operator role where you are a manager.");
        expect(requirementNotice(req(), false, { ...spaceManager, reach: 'mixed' })!.notice.detail).toContain("that your own covers");
    });

    it('names a security-settings change only to who may approve one, and keeps the administrator\'s own notice', () => {
        expect(requirementNotice(req(), false, spaceAdmin)!.notice.detail).toContain('a security-settings change');
        const admin = requirementNotice(req({ canChange: true }), false, spaceAdmin)!;
        expect(admin.notice.detail).toContain('Creating, revoking or deleting one of its CAs starts no ceremony.');
        expect(admin.link?.label).toBe('Key ceremony settings');
    });

    it('keeps every one of these notices to 20 to 40 words', () => {
        const notices = [
            requirementNotice(req(), false, operator)!, requirementNotice(req({ requireKeyCeremony: true }), true, operator)!,
            requirementNotice(req(), false, spaceAdmin)!, requirementNotice(req({ requireKeyCeremony: true }), true, spaceAdmin)!,
            requirementNotice(req(), false, { families: ['CaCreation', 'PolicyChange'], approves: ['CaCreation'], cas: [], reach: null })!,
            requirementNotice(req({ scope: 'instance', spaceId: null, spaceName: null }), false, operator)!,
            requirementNotice(null, true, caOperator)!, requirementNotice(null, true, nothing)!,
            requirementNotice(req({ requireKeyCeremony: true }), true, caOperator)!, requirementNotice(req(), false, caOperator)!,
            requirementNotice(req(), false, spaceManager)!, requirementNotice(req({ requireKeyCeremony: true }), true, spaceManager)!,
        ];
        for (const n of notices) {
            expect(words(n.notice), n.notice.detail).toBeGreaterThanOrEqual(20);
            expect(words(n.notice), n.notice.detail).toBeLessThanOrEqual(40);
        }
    });

    it('links the settings only for a viewer who may open them, and packs the filter row left', () => {
        const page = source('pages/Ceremonies.tsx');
        expect(page).toContain('requirementLine?.link && allows(SYSTEM_ADMIN)');
        expect(page).toContain('typeOptions.map((o)');
        expect(page).not.toContain('FAMILY_OPTIONS.map');
        expect(page).not.toContain('items-end justify-between');
    });
});
