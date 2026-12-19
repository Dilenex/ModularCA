import { describe, expect, it } from 'vitest';
import {
    NOT_ENFORCED_TEXT, belongsToText, capabilityCountText, catalogByArea, holdingsByArea, limitText, roleSummary, scopeText, sourceText,
    templateDescription, type CapabilityEntry,
} from '@adminui/pages/accessText';
import {
    ACTION_LABELS, CEREMONY_LINE, accountEditBody, actionConfirmText, actionsForState, fullName, generateTemporaryPassword,
    groupCountText, memberNameText, mfaText, passwordExpiryText, passwordRulesText,
} from '@adminui/pages/userAccount';
import { lockedOut, userMatches, userStatus, usersEmptyText, type UserFilter } from '@adminui/pages/userFilters';
import {
    addLimited, bindingsBody, bindingsDiffer, deleteRolesText, holdersText, limitIsRead, setUnlimited, unlimited,
} from '@adminui/pages/roleModel';
import { MEMBERSHIP_BATCH_LIMIT, batchTooLarge, changeReason, memberBatchSummary } from '@adminui/pages/memberships';
import { pickMatches, pickSections, togglePick } from '@adminui/components/pickList';
import { caDisplayName, groupAppliesTo, groupSortKey, isSystemSigningCaGroup, mayChangeMembers } from '@adminui/pages/groupScope';
import { Capabilities } from '@shared/generated';

const catalog: CapabilityEntry[] = [
    { capability: 'cert.request', area: 'Certificates', label: 'Request certificates', unchecked: false, limitable: false },
    { capability: 'cert.view', area: 'Certificates', label: 'See certificates', unchecked: false, limitable: false },
    { capability: 'profile.use', area: 'Profiles', label: 'Use profiles', unchecked: false, limitable: true },
    { capability: 'audit.view', area: 'Audit', label: 'Read the audit log', unchecked: false, limitable: false },
];

describe('access in words', () => {
    it('says where something applies, naming the CA and its space', () => {
        expect(scopeText({ kind: 'instance' })).toBe('Every CA');
        expect(scopeText({ kind: 'space', spaceName: 'Retail' })).toBe('Every CA in Retail');
        expect(scopeText({ kind: 'ca', certificateAuthorityName: 'web-issuing', spaceName: 'Retail' })).toBe('web-issuing (Retail)');
        expect(scopeText({ kind: 'none' })).toMatch(/^Nowhere/);
    });

    it('says what a group belongs to, by name, for the SSH section', () => {
        expect(belongsToText({ kind: 'ca', certificateAuthorityName: 'CA3 Root CA', spaceName: 'Retail' })).toBe('the CA CA3 Root CA');
        expect(belongsToText({ kind: 'space', spaceName: 'Retail' })).toBe('the space Retail');
        expect(belongsToText({ kind: 'instance' })).toBe('the instance');
    });

    it('counts a group\'s capabilities for its collapsed heading, and words the role page\'s note', () => {
        expect(capabilityCountText(1)).toBe('1 capability');
        expect(capabilityCountText(12)).toBe('12 capabilities');
        expect(capabilityCountText(20, true)).toBe('Everything');
        expect(NOT_ENFORCED_TEXT).toBe('Not enforced yet');
    });

    it('names a group member by full name, and a dash rather than the username again', () => {
        expect(memberNameText({ username: 'ann', firstName: 'Ann', lastName: 'Lee' })).toBe('Ann Lee');
        expect(memberNameText({ username: 'ann', displayName: 'ann' })).toBe('-');
        expect(memberNameText({ username: 'ann' })).toBe('-');
    });

    it('counts an account\'s groups for the Users list', () => {
        expect(groupCountText(0)).toBe('-');
        expect(groupCountText(1)).toBe('1 group');
        expect(groupCountText(8)).toBe('8 groups');
    });

    it('says where a capability comes from, and the profile a limit names', () => {
        expect(sourceText({ kind: 'base-role', roleName: 'Operator' })).toBe('Base role Operator');
        expect(sourceText({ kind: 'role', roleName: 'Reviewers' })).toBe('Role Reviewers');
        expect(sourceText({ kind: 'user-role', roleName: 'Helpdesk' })).toBe('Role Helpdesk, assigned directly');
        expect(sourceText({ kind: 'group-grant', resourceType: 'CertProfile', resourceName: 'web' })).toBe('Granted to the group, for certificate profile web only');
        expect(limitText({ resourceType: 'SigningProfile', resourceName: null })).toBe('one signing profile');
        expect(limitText({ resourceType: null })).toBeNull();
    });

    it('lays holdings out by area in the server\'s order', () => {
        const h = (capability: string, area: string) => ({ capability, area, label: capability, unchecked: false, limitedToProfiles: false, sources: [] });
        expect(holdingsByArea([h('a', 'Certificates'), h('b', 'Audit'), h('c', 'Certificates')]).map((s) => [s.area, s.holdings.length]))
            .toEqual([['Certificates', 2], ['Audit', 1]]);
    });

    it('sums a role up by area, saying where it holds only part of one', () => {
        expect(roleSummary([], catalog)).toBe('None');
        expect(roleSummary(catalog.map((c) => c.capability), catalog)).toBe('Everything');
        expect(roleSummary(['cert.request', 'audit.view'], catalog)).toBe('Certificates (1 of 2), Audit');
        expect(roleSummary(['cert.request', 'cert.view', 'retired.thing'], catalog)).toBe('Certificates, 1 other');
    });

    it('lists the catalog by area, leaving out an area with nothing in it', () => {
        expect(catalogByArea({ areas: ['Certificates', 'Enrollment', 'Audit'], capabilities: catalog, limitResourceTypes: [] }).map((s) => s.area))
            .toEqual(['Certificates', 'Audit']);
        expect(catalogByArea(null)).toEqual([]);
    });

    it('describes an Administrator group of one CA without instance administration', () => {
        expect(templateDescription('Administrator', 'ca')).toMatch(/on this CA/);
        expect(templateDescription('Administrator', 'ca')).toMatch(/Nothing instance-wide/);
        expect(templateDescription('Administrator', 'instance')).toMatch(/whole instance/);
        expect(templateDescription('Requester', 'space')).toBe('Request certificates and see them, on every CA of the space.');
        expect(templateDescription(null, 'ca')).toMatch(/Holds nothing/);
    });
});

describe('accounts', () => {
    const now = new Date('2026-12-17T12:00:00Z');
    const any: UserFilter = { search: '', status: '', signIn: '', groupId: '' };

    it('reads a temporary lockout as locked until it ends', () => {
        const out = { isActive: true, lockoutEndUtc: '2026-12-17T12:10:00Z' };
        expect(lockedOut(out, now)).toBe(true);
        expect(userStatus(out, now)).toBe('locked');
        expect(userMatches(out, { ...any, status: 'locked' }, now)).toBe(true);
        expect(userStatus({ isActive: true, lockoutEndUtc: '2026-12-17T11:00:00Z' }, now)).toBe('active');
    });

    it('says why the list is empty by the filters in force', () => {
        expect(usersEmptyText(any)).toBe('No users yet.');
        expect(usersEmptyText({ ...any, status: 'locked' })).toMatch(/match these filters/);
        expect(usersEmptyText({ ...any, groupId: 'g1' })).toMatch(/match these filters/);
    });

    it('names an account and its second factor and password expiry', () => {
        expect(fullName({ firstName: 'Ada', lastName: 'Lovelace' })).toBe('Ada Lovelace');
        expect(fullName({ firstName: '', lastName: '', displayName: 'Service' })).toBe('Service');
        expect(fullName({})).toBe('-');
        expect(mfaText({ mfaEnrolledAt: '2026-01-01T00:00:00Z' })).toBe('Enrolled');
        expect(mfaText({})).toBe('Not enrolled');
        const date = (d: string) => d.slice(0, 10);
        expect(passwordExpiryText({ passwordNeverExpires: true, passwordExpiration: '2027-01-01T00:00:00Z' }, now, date)).toBe('Never');
        expect(passwordExpiryText({ passwordExpiration: '2026-12-01T00:00:00Z' }, now, date)).toBe('Expired');
        expect(passwordExpiryText({ passwordExpiration: '2027-02-01T00:00:00Z' }, now, date)).toBe('2027-02-01');
    });

    it('offers Unlock only while locked, and Enable or Disable by state', () => {
        expect(actionsForState({ isActive: true }, now)).toEqual(['disable', 'resetPassword', 'resetMfa', 'delete']);
        expect(actionsForState({ isActive: false, isLocked: true }, now)).toEqual(['unlock', 'enable', 'resetPassword', 'resetMfa', 'delete']);
        expect(actionsForState({ isActive: true, lockoutEndUtc: '2026-12-17T13:00:00Z' }, now)[0]).toBe('unlock');
        expect(ACTION_LABELS.unlock).toBe('Unlock');
    });

    it('shows a dash and offers no Unlock where the server withheld the sign-in facts', () => {
        expect(mfaText({ signInFactsShown: false })).toBe('-');
        expect(mfaText({ signInFactsShown: true, mfaEnrolledAt: null })).toBe('Not enrolled');
        expect(actionsForState({ isActive: true, isLocked: true, signInFactsShown: false }, now)).not.toContain('unlock');
        expect(actionsForState({ isActive: true, isLocked: true, signInFactsShown: true }, now)[0]).toBe('unlock');
    });

    it('keeps each confirmation short', () => {
        for (const k of ['unlock', 'enable', 'disable', 'resetPassword', 'resetMfa', 'delete'] as const) {
            const words = actionConfirmText(k, 'alice').split(/\s+/).length;
            expect(words).toBeLessThanOrEqual(40);
        }
        expect(CEREMONY_LINE.split(/\s+/).length).toBeLessThanOrEqual(40);
    });

    it('sends only the fields that changed', () => {
        const before = { username: 'alice', email: 'a@x', firstName: 'A', lastName: 'L', passwordNeverExpires: false, passwordSource: 'Inherit' };
        expect(accountEditBody(before, { ...before })).toEqual({});
        expect(accountEditBody(before, { ...before, firstName: ' Ada ', passwordNeverExpires: true }))
            .toEqual({ firstName: 'Ada', passwordNeverExpires: true });
    });

    it('words the password policy', () => {
        expect(passwordRulesText({ minLength: 15, maxLength: 128, minDigits: 1, useBundledBlocklist: true }))
            .toBe('At least 15 characters, at most 128, with 1 digit. Common passwords are refused.');
        expect(passwordRulesText({ minLength: 12, requireUppercase: true, minSpecial: 2 }))
            .toBe('At least 12 characters, with 1 uppercase letter, 2 symbols.');
        expect(passwordRulesText(null)).toMatch(/password policy/);
    });

    it('generates a temporary password that meets the policy', () => {
        let seed = 7;
        const random = (bound: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % bound; };
        const p = generateTemporaryPassword({ minLength: 24, minUppercase: 3, minDigits: 1 }, random);
        expect(p).toHaveLength(24);
        expect(p.replace(/[^A-Z]/g, '').length).toBeGreaterThanOrEqual(3);
        expect(p.replace(/[^a-z]/g, '').length).toBeGreaterThanOrEqual(2);
        expect(p.replace(/[^0-9]/g, '').length).toBeGreaterThanOrEqual(2);
        expect(p.replace(/[A-Za-z0-9]/g, '').length).toBeGreaterThanOrEqual(2);
        expect(generateTemporaryPassword(null, random)).toHaveLength(20);
    });
});

describe('roles', () => {
    const cat = { areas: ['Profiles'], capabilities: catalog, limitResourceTypes: ['CertProfile', 'SigningProfile', 'RequestProfile'] };

    it('keeps the limited bindings when a capability is switched everywhere', () => {
        const start = [{ capability: 'profile.use', resourceType: 'CertProfile', resourceId: 'p1' }];
        const on = setUnlimited(start, 'profile.use', true);
        expect(unlimited(on)).toEqual(new Set(['profile.use']));
        expect(on).toHaveLength(2);
        expect(setUnlimited(on, 'profile.use', false)).toEqual(start);
        expect(addLimited(start, { ...start[0] })).toHaveLength(1);
        expect(bindingsDiffer(start, on)).toBe(true);
        expect(bindingsDiffer(on, [...on].reverse())).toBe(false);
        expect(bindingsBody([{ capability: 'cert.view', resourceType: null, resourceId: null }])).toEqual([{ capability: 'cert.view', resourceType: undefined, resourceId: undefined }]);
    });

    it('marks a limit the server never reads', () => {
        expect(limitIsRead({ capability: 'profile.use', resourceType: 'CertProfile', resourceId: 'p1' }, cat)).toBe(true);
        expect(limitIsRead({ capability: 'cert.view', resourceType: 'ca', resourceId: 'c1' }, cat)).toBe(false);
        expect(limitIsRead({ capability: 'profile.use', resourceType: 'CertProfile', resourceId: null }, cat)).toBe(false);
    });

    it('says who holds a role and what deleting takes away', () => {
        expect(holdersText(0, 0)).toBe('Nobody');
        expect(holdersText(2, 1)).toBe('2 groups, 1 user directly');
        expect(deleteRolesText([{ name: 'Reviewers', isBuiltIn: false, groupCount: 1 }]))
            .toBe('Delete the role Reviewers? It is held by 1 group; they lose what it gives. This cannot be undone.');
        expect(deleteRolesText([{ name: 'A', isBuiltIn: false }, { name: 'Operator', isBuiltIn: true }]))
            .toBe('Delete the role A? Nobody holds it. 1 built-in role is skipped. This cannot be undone.');
    });
});

describe('memberships', () => {
    it('gives the reason of each change that did not apply', () => {
        expect(changeReason({ status: 'added' })).toBeNull();
        expect(changeReason({ status: 'ceremony' })).toBeNull();
        expect(changeReason({ status: 'refused', error: 'This is the last group the account is in.' })).toBe('This is the last group the account is in.');
        expect(changeReason({ status: 'denied' })).toMatch(/may not change/);
    });

    it('refuses a batch over the limit the server applies', () => {
        expect(MEMBERSHIP_BATCH_LIMIT).toBe(200);
        expect(batchTooLarge(200)).toBeNull();
        expect(batchTooLarge(201)).toMatch(/at most 200/);
    });

    it('sums a batch up, warning when something did not apply', () => {
        const s = memberBatchSummary({ added: 1, ceremonies: 1, results: [
            { userId: 'u1', status: 'added' }, { userId: 'u2', status: 'ceremony' }, { userId: 'u3', status: 'not_found' },
        ] }, (r) => r.userId ?? '?');
        expect(s.tone).toBe('warning');
        expect(s.text).toBe('1 added · 1 ceremony opened for approval · 1 not changed');
        expect(s.lines).toEqual(['u3: not found, or not one you can see']);
        expect(memberBatchSummary({ removed: 2, results: [] }, () => '').tone).toBe('success');
        expect(memberBatchSummary({ ceremonies: 2 }, () => '').text).toBe('2 ceremonies opened for approval');
    });
});

describe('pick lists', () => {
    const options = [
        { id: 'g1', label: 'Operators', section: 'CA web' },
        { id: 'g2', label: 'Auditors', detail: 'Auditor', section: 'Instance' },
        { id: 'g3', label: 'Requesters', section: 'CA web' },
    ];

    it('matches every word of the search in the label, detail or section', () => {
        expect(pickMatches(options[0], 'web oper')).toBe(true);
        expect(pickMatches(options[1], 'auditor instance')).toBe(true);
        expect(pickMatches(options[1], 'web')).toBe(false);
    });

    it('lists matches by section in first-seen order, and toggles a pick', () => {
        expect(pickSections(options, '').map((s) => [s.section, s.options.length])).toEqual([['CA web', 2], ['Instance', 1]]);
        expect(pickSections(options, 'req').map((s) => s.section)).toEqual(['CA web']);
        expect(togglePick(['g1'], 'g2')).toEqual(['g1', 'g2']);
        expect(togglePick(['g1', 'g2'], 'g1')).toEqual(['g2']);
    });
});

describe('groups by where they apply', () => {
    const cas = new Map([['ca1', { id: 'ca1', label: 'web', name: 'Web Issuing CA', spaceId: 's1' }], ['sys', { id: 'sys', label: 'system-signing-ca' }]]);
    const spaces = new Map([['s1', 'Retail']]);

    it('says where a group applies in the account page\'s words, by display name, and sorts the instance first, then spaces, then CAs', () => {
        expect(groupAppliesTo({ isSystemGroup: true }, cas, spaces)).toBe(scopeText({ kind: 'instance' }));
        expect(groupAppliesTo({ spaceId: 's1' }, cas, spaces)).toBe(scopeText({ kind: 'space', spaceName: 'Retail' }));
        expect(groupAppliesTo({ spaceId: 's1', certificateAuthorityId: 'ca1' }, cas, spaces))
            .toBe(scopeText({ kind: 'ca', certificateAuthorityName: 'Web Issuing CA', spaceName: 'Retail' }));
        expect(groupAppliesTo({ spaceId: 's1', certificateAuthorityId: 'ca1' }, cas, spaces)).toBe('Web Issuing CA (Retail)');
        expect(groupAppliesTo({ certificateAuthorityId: 'gone' }, cas, spaces)).toBe('Unknown CA');
        expect(groupAppliesTo({}, cas, spaces)).toBe('Nowhere');
        expect(caDisplayName({ id: 'x', label: 'ca3-root-ca', name: 'CA3 Root CA' })).toBe('CA3 Root CA');
        const rows = [
            { displayName: 'b', spaceId: 's1', certificateAuthorityId: 'ca1' },
            { displayName: 'a', spaceId: 's1' },
            { displayName: 'z', isSystemGroup: true },
        ];
        expect(rows.sort((x, y) => groupSortKey(x, cas, spaces).localeCompare(groupSortKey(y, cas, spaces))).map((r) => r.displayName)).toEqual(['z', 'a', 'b']);
    });

    it('knows the system signing CA\'s groups, which no account is offered', () => {
        expect(isSystemSigningCaGroup({ certificateAuthorityId: 'sys' }, cas)).toBe(true);
        expect(isSystemSigningCaGroup({ certificateAuthorityId: 'ca1' }, cas)).toBe(false);
    });

    it('lets a member change follow the group\'s own scope, as the server does', () => {
        const caAdmin = { system: [], cas: [{ id: 'ca1', label: 'web', name: 'web', isSshCa: false, spaceId: 's1', spaceName: 'Retail', spaceSlug: 'retail', capabilities: [Capabilities.GroupManage] }], spaces: [] };
        expect(mayChangeMembers(caAdmin, false, { certificateAuthorityId: 'ca1', spaceId: 's1' })).toBe(true);
        expect(mayChangeMembers(caAdmin, false, { spaceId: 's1' })).toBe(false);
        expect(mayChangeMembers(caAdmin, false, { isSystemGroup: true })).toBe(false);
        expect(mayChangeMembers(caAdmin, true, { isSystemGroup: true })).toBe(true);
        const systemAdmin = { system: [Capabilities.SystemManage, Capabilities.GroupManage], cas: [], spaces: [] };
        expect(mayChangeMembers(systemAdmin, false, {})).toBe(true);
        expect(mayChangeMembers(systemAdmin, false, { isSystemGroup: true })).toBe(false);
    });
});
