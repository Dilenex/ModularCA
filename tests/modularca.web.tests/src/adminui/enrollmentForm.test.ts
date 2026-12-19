import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
    applyDefaults, buildCmpRequest, buildTokenRequest, CA_REASON, caIdOfScope, credentialsQuery, credentialStatus, defaultsMismatch,
    defaultsMismatchText, defaultsSource, defaultTokenScope, enrollmentFormProblem,
    emptyEnrollmentForm, enrollmentKind, ENROLLMENT_PROTOCOLS, enrollmentProtocolMeta, EnrollmentFormState, lifetimeHours,
    madeBeforeNamedProfiles, namesProfiles, offeredProtocols, protocolStart, readDefaults, RESTRICTIONS_REASON, scopeDisplayName, showsQrResult,
    readCredentialsPage, STATUS_BADGE, tokenAcceptedAt, TOKEN_SCOPE_REASON, tokenScopeOptions, usesText, validateEnrollmentForm,
    createdByText, protocolOffText, soleScopeHint,
} from '@adminui/components/enrollmentForm';
import type { CaCapabilities, EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, MINE_SCOPE, type Scope } from '@adminui/scope';

/**
 * The protocol catalog, field logic and list helpers behind the Enrollment Credentials page. A
 * token for the public enrollment page is for one CA and names the three profiles it issues
 * under, filled from the CA's settings as the server reports them; a SCEP token may be accepted
 * across a space and names none; a CMP credential names a CA through a signing profile. These pin
 * what each request body carries and that the form cannot be sent until it is complete.
 */

const page: EnrollmentFormState = {
    ...emptyEnrollmentForm('ca:r3'),
    protocol: 'QR',
    lifetime: 2,
    lifetimeUnit: 'days',
    unlimitedUses: false,
    maxUses: 5,
    subjectRestriction: [{ type: 'DN', value: 'O=Acme' }],
    sanRestriction: [{ type: 'DNS', value: 'acme.test' }],
    signingProfileId: 'sp3',
    certProfileId: 'cp3',
    requestProfileId: 'rp3',
};
const scep: EnrollmentFormState = { ...page, protocol: 'SCEP', tokenScope: 'space:stg', signingProfileId: '', certProfileId: '', requestProfileId: '' };
const cmp: EnrollmentFormState = { ...page, protocol: 'CMP', referenceValue: 'fleet', signingProfileId: 'sp3', certProfileId: '', requestProfileId: '', subjectRestriction: [], sanRestriction: [] };

// A reference validator that only rejects the empty string, so these tests exercise the form
// logic rather than the reference-character rules (those have their own tests).
const refOk = (v: string) => (v.trim() ? null : 'Reference value is required.');

describe('the protocol catalog', () => {
    it('offers exactly the protocols the server redeems a credential under, QR first and CMP last', () => {
        expect(ENROLLMENT_PROTOCOLS.map(p => p.value)).toEqual(['QR', 'SCEP', 'CMP']);
    });

    it('maps each protocol to how it is created, and only the page token names profiles', () => {
        expect(['QR', 'SCEP', 'CMP'].map(enrollmentKind)).toEqual(['token', 'token', 'cmp']);
        expect(['QR', 'SCEP', 'CMP'].map(namesProfiles)).toEqual([true, false, false]);
    });

    it('treats nothing-selected and unknown values as no kind, EST among them', () => {
        expect(enrollmentKind('')).toBeNull();
        expect(enrollmentKind(null)).toBeNull();
        expect(enrollmentKind('EST')).toBeNull();
        expect(enrollmentProtocolMeta('ACME')).toBeUndefined();
        expect(validateEnrollmentForm({ ...page, protocol: 'EST' }, refOk)).toBe('Choose a protocol.');
    });

    it('does not offer a protocol switched off instance-wide; the page has no switch of its own', () => {
        expect(offeredProtocols(['ACME', 'EST', 'CMP']).map(p => p.value)).toEqual(['QR', 'CMP']);
        expect(offeredProtocols([]).map(p => p.value)).toEqual(['QR']);
        expect(offeredProtocols(['scep']).map(p => p.value)).toEqual(['QR', 'SCEP']);
        expect(offeredProtocols(null).map(p => p.value)).toEqual(['QR', 'SCEP', 'CMP']);
    });

    it('shows the QR result only for the QR protocol', () => {
        expect(showsQrResult('QR')).toBe(true);
        for (const p of ['SCEP', 'CMP', 'EST', '']) expect(showsQrResult(p)).toBe(false);
    });
});

describe('lifetime and uses', () => {
    it('start on a day and one use for a token, and 30 days with no limit for CMP', () => {
        expect(protocolStart('QR')).toEqual({ lifetime: 1, lifetimeUnit: 'days', unlimitedUses: false, maxUses: 1 });
        expect(protocolStart('CMP')).toEqual({ lifetime: 30, lifetimeUnit: 'days', unlimitedUses: true, maxUses: 1 });
    });

    it('turn a number and a unit into hours, and nothing that is not above zero', () => {
        expect(lifetimeHours(2, 'days')).toBe(48);
        expect(lifetimeHours(6, 'hours')).toBe(6);
        expect(lifetimeHours('', 'days')).toBeNull();
        expect(lifetimeHours(0, 'hours')).toBeNull();
    });

    it('refuse a blank lifetime instead of sending a default the operator never chose', () => {
        expect(validateEnrollmentForm({ ...page, lifetime: '' }, refOk)).toContain('how long');
        expect(validateEnrollmentForm({ ...page, lifetime: 3700, lifetimeUnit: 'days' }, refOk)).toContain('ten years');
    });

    it('ask for a number of uses unless Unlimited uses is on', () => {
        expect(validateEnrollmentForm({ ...page, maxUses: '' }, refOk)).toContain('Unlimited uses');
        expect(validateEnrollmentForm({ ...page, maxUses: 0 }, refOk)).toContain('Unlimited uses');
        expect(validateEnrollmentForm({ ...page, maxUses: '', unlimitedUses: true }, refOk)).toBeNull();
    });
});

describe('validation', () => {
    it('requires a protocol, then where it is accepted', () => {
        expect(validateEnrollmentForm({ ...page, protocol: '' }, refOk)).toBe('Choose a protocol.');
        expect(validateEnrollmentForm({ ...page, tokenScope: '' }, refOk)).toBe(CA_REASON);
        expect(validateEnrollmentForm({ ...scep, tokenScope: '' }, refOk)).toBe(TOKEN_SCOPE_REASON);
    });

    it('keeps a page token and a CMP credential to one CA, and lets a SCEP token span a space', () => {
        expect(validateEnrollmentForm({ ...page, tokenScope: 'space:stg' }, refOk)).toBe(CA_REASON);
        expect(validateEnrollmentForm({ ...cmp, tokenScope: 'instance' }, refOk)).toBe(CA_REASON);
        expect(validateEnrollmentForm(scep, refOk)).toBeNull();
    });

    it('requires the three profiles of a page token', () => {
        expect(validateEnrollmentForm(page, refOk)).toBeNull();
        expect(validateEnrollmentForm({ ...page, signingProfileId: '' }, refOk)).toContain('signing profile');
        expect(validateEnrollmentForm({ ...page, certProfileId: '' }, refOk)).toContain('certificate profile');
        expect(validateEnrollmentForm({ ...page, requestProfileId: '' }, refOk)).toContain('request profile');
    });

    it('requires a reference value and a signing profile for CMP', () => {
        expect(validateEnrollmentForm({ ...cmp, referenceValue: '' }, refOk)).toBe('Reference value is required.');
        expect(validateEnrollmentForm({ ...cmp, signingProfileId: '' }, refOk)).toContain('signing profile');
        expect(validateEnrollmentForm(cmp, refOk)).toBeNull();
    });

    it('refuses a SCEP token where the server says SCEP cannot run', () => {
        expect(validateEnrollmentForm({ ...scep, tokenScope: 'ca:r3' }, refOk, 'SCEP is switched off instance-wide.')).toBe('SCEP is switched off instance-wide.');
    });

    it('limits the name to what the server stores', () => {
        expect(validateEnrollmentForm({ ...page, name: 'n'.repeat(101) }, refOk)).toContain('100');
        expect(validateEnrollmentForm({ ...page, name: 'n'.repeat(100) }, refOk)).toBeNull();
    });

    it('blocks a token with an invalid restriction row, and ignores restrictions for CMP', () => {
        expect(validateEnrollmentForm({ ...page, subjectRestriction: [{ type: 'DN', value: 'Acme' }] }, refOk)).toBe(RESTRICTIONS_REASON);
        expect(validateEnrollmentForm({ ...scep, sanRestriction: [{ type: 'DNS', value: '*.acme.test' }] }, refOk)).toBe(RESTRICTIONS_REASON);
        expect(validateEnrollmentForm({ ...page, sanRestriction: [{ type: 'DNS', value: '' }] }, refOk)).toBeNull();
        expect(validateEnrollmentForm({ ...cmp, subjectRestriction: [{ type: 'DN', value: 'bad' }] }, refOk)).toBeNull();
    });
});

describe('where a problem is shown', () => {
    it('names the field a missing choice or a wrong value belongs to', () => {
        expect(enrollmentFormProblem({ ...page, tokenScope: '' }, refOk)).toEqual({ field: 'scope', message: CA_REASON, missing: true });
        expect(enrollmentFormProblem({ ...page, certProfileId: '' }, refOk)).toMatchObject({ field: 'cert', missing: true });
        expect(enrollmentFormProblem({ ...cmp, referenceValue: '' }, refOk)).toMatchObject({ field: 'reference', missing: true });
        expect(enrollmentFormProblem({ ...cmp, referenceValue: 'a b' }, () => 'Use letters, digits, and . _ : @ - only.')).toMatchObject({ field: 'reference', missing: false });
        expect(enrollmentFormProblem({ ...page, lifetime: '' }, refOk)).toMatchObject({ field: 'lifetime', missing: false });
        expect(enrollmentFormProblem({ ...page, maxUses: '' }, refOk)).toMatchObject({ field: 'uses', missing: false });
        expect(enrollmentFormProblem({ ...page, subjectRestriction: [{ type: 'DN', value: 'Acme' }] }, refOk)).toMatchObject({ field: 'restrictions', message: RESTRICTIONS_REASON });
        expect(enrollmentFormProblem({ ...scep, tokenScope: 'ca:r3' }, refOk, 'SCEP is switched off instance-wide.')).toMatchObject({ field: 'scep', missing: false });
        expect(enrollmentFormProblem(page, refOk)).toBeNull();
    });

    it('is no longer one amber line at the foot of the form', () => {
        const source = readFileSync(join(resolve(__dirname, '../../../..'), 'modularca.adminui/src/pages/EnrollmentManagement.tsx'), 'utf8');
        expect(source).not.toContain('<FieldHint tone="warn">{problem}</FieldHint>');
        for (const field of ['scope', 'signing', 'cert', 'request', 'reference', 'lifetime', 'uses', 'name', 'restrictions'])
            expect(source).toContain(`field="${field}"`);
    });
});

describe('request bodies', () => {
    it('a page token names its CA and its three profiles', () => {
        expect(buildTokenRequest({ ...page, name: '  Lobby  ' })).toEqual({
            scope: 'Ca', scopeId: 'r3', signingProfileId: 'sp3', certProfileId: 'cp3', requestProfileId: 'rp3', name: 'Lobby',
            expiresInHours: 48, maxUses: 5, subjectRestriction: 'O=Acme', sanRestriction: 'acme.test', protocol: 'QR',
        });
    });

    it('a SCEP token names no profile, since SCEP issues under the CA\'s settings', () => {
        const body = buildTokenRequest({ ...scep, signingProfileId: 'left-over' });
        expect(body).toMatchObject({ scope: 'Space', scopeId: 'stg', protocol: 'SCEP', name: null });
        expect(body).not.toHaveProperty('signingProfileId');
        expect(body).not.toHaveProperty('certProfileId');
        expect(body).not.toHaveProperty('requestProfileId');
    });

    it('unlimited uses are sent as 0, and blank restrictions as null', () => {
        const body = buildTokenRequest({ ...page, unlimitedUses: true, subjectRestriction: [], sanRestriction: [{ type: 'DNS', value: ' ' }] });
        expect(body.maxUses).toBe(0);
        expect(body.subjectRestriction).toBeNull();
        expect(body.sanRestriction).toBeNull();
    });

    it('the CMP body carries only the fields the CMP endpoint takes, reference trimmed', () => {
        const body = buildCmpRequest({ ...cmp, referenceValue: '  fleet-1  ', name: 'Printers' });
        expect(body).toEqual({ referenceValue: 'fleet-1', signingProfileId: 'sp3', name: 'Printers', expiresInHours: 48, maxUses: 5 });
        expect(body).not.toHaveProperty('subjectRestriction');
        expect(body).not.toHaveProperty('protocol');
    });
});

describe('the CA\'s defaults', () => {
    const answer = {
        caId: 'r3', caName: 'Staging R3', caLabel: 'staging-r3',
        page: { signingProfileId: 'sp3', certProfileId: 'cp3', requestProfileId: null, fromProtocol: 'EST' },
        signingProfiles: [{ id: 'sp3', name: 'R3 signing' }], certProfiles: [{ id: 'cp3', name: 'Device' }],
        requestProfiles: [{ id: 'rp3', name: 'Held', requireApproval: true }],
        enrollmentPageBase: 'https://ca.example.test/api/v1/public/enroll/',
        scep: { unavailable: null, enabledAtCa: false, clientAddress: 'https://ca.example.test/scep/staging-r3' },
        cmp: { signingProfileId: 'sp3', certProfileName: 'Device', requestProfileName: null, enabledAtCa: true, servedInstanceWide: true, clientAddress: 'https://ca.example.test/cmp/staging-r3' },
    };

    it('are read with what each profile list holds', () => {
        const d = readDefaults(answer);
        expect(d.page).toEqual({
            signingProfileId: 'sp3', certProfileId: 'cp3', requestProfileId: null, fromProtocol: 'EST', certProfileFromRequestProfile: false, settingsCertProfileId: null,
        });
        expect(d.requestProfiles).toEqual([{ id: 'rp3', name: 'Held', requireApproval: true }]);
        expect(d.cmp.clientAddress).toBe('https://ca.example.test/cmp/staging-r3');
        expect(readDefaults({}).page.fromProtocol).toBeNull();
    });

    it('fill a page token\'s profiles, a CMP credential\'s signing profile, and nothing for SCEP', () => {
        const d = readDefaults(answer);
        expect(applyDefaults({ ...page, signingProfileId: '', certProfileId: '', requestProfileId: 'old' }, d))
            .toMatchObject({ signingProfileId: 'sp3', certProfileId: 'cp3', requestProfileId: '' });
        expect(applyDefaults({ ...cmp, signingProfileId: '' }, d).signingProfileId).toBe('sp3');
        expect(applyDefaults({ ...scep, signingProfileId: 'x' }, d)).toMatchObject({ signingProfileId: '', certProfileId: '', requestProfileId: '' });
        expect(applyDefaults(page, null)).toMatchObject({ signingProfileId: '', certProfileId: '', requestProfileId: '' });
    });

    it('say where the profiles came from, and when one must be chosen', () => {
        const d = readDefaults(answer);
        expect(defaultsSource(d)).toContain('EST settings');
        expect(defaultsSource(d)).toContain('choose one');
        expect(defaultsSource(readDefaults({ ...answer, page: { fromProtocol: null } }))).toContain('choose them');
    });

    it('keep the plain hint plain, and name the pair that does not go together in a line of its own', () => {
        const led = readDefaults({
            ...answer,
            page: { ...answer.page, certProfileId: 'cp4', requestProfileId: 'rp3', certProfileFromRequestProfile: true, settingsCertProfileId: 'cp3' },
            certProfiles: [{ id: 'cp3', name: 'Device' }, { id: 'cp4', name: 'Kiosk' }],
        });
        expect(led.page.certProfileFromRequestProfile).toBe(true);
        const hint = defaultsSource(led);
        expect(hint).toBe("Filled from this CA's EST settings. The page issues under exactly these, even if those settings change later.");

        const mismatch = defaultsMismatch(led);
        expect(mismatch).toEqual({ settings: 'EST', certProfile: 'Device', requestProfile: 'Held', filled: 'Kiosk' });
        const words = `${defaultsMismatchText(mismatch!)} Protocol Config.`;
        expect(words).toContain('certificate profile "Device" with request profile "Held"');
        expect(words).toContain('"Kiosk" was filled in');
        expect(words.trim().split(/\s+/).length).toBeLessThanOrEqual(40);

        expect(defaultsMismatch(readDefaults(answer))).toBeNull();
        expect(defaultsMismatch(null)).toBeNull();

        // A viewer who cannot open Protocol Config reads only what affects their choice.
        const plain = defaultsMismatchText(mismatch!, false);
        expect(plain).toBe('"Kiosk" was filled in, because request profile "Held" does not allow the certificate profile this CA\'s EST settings name.');
        expect(plain).not.toMatch(/Fix|Protocol Config/);
    });

    it('say where a protocol switched off at the CA is turned on only to who may do it', () => {
        expect(protocolOffText('SCEP', true)).toContain('turn it on under Protocol Config before the token can be used');
        expect(protocolOffText('CMP', false)).toBe(' CMP is off for this CA, so the credential cannot be used until a CA manager turns it on.');
        expect(protocolOffText('SCEP', false)).not.toContain('Protocol Config');
        const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/EnrollmentManagement.tsx'), 'utf8');
        expect(page).toContain('allows(CA_MANAGE) && can(capabilities, Capabilities.CaManage, chosenCaId)');
        expect(page).toContain('defaultsMismatchText(mismatch, false)');
        expect(page).not.toContain("' SCEP is off for this CA: turn it on under Protocol Config");
    });
});

describe('who made a credential', () => {
    it('is named when the server names them, and otherwise is another account, never a dash', () => {
        expect(createdByText({ createdBy: 'alice' })).toBe('alice');
        expect(createdByText({ createdBy: null })).toBe('another account');
        expect(createdByText({})).toBe('another account');
        const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/EnrollmentManagement.tsx'), 'utf8');
        expect(page).not.toContain("{t.createdBy || '-'}");
        expect(page).toContain('render: (t) => <span className="text-ink-muted truncate">{createdByText(t)}</span>');
    });
});

describe('where a credential is accepted', () => {
    const ca = (id: string, spaceId: string | null, extra: Partial<CaCapabilities> = {}): CaCapabilities => ({
        id, label: id, name: id, isSshCa: false, spaceId, spaceName: spaceId ? 'Staging' : '', spaceSlug: spaceId ?? '', capabilities: ['cert.revoke'], ...extra,
    });
    const admin: EffectiveCapabilities = {
        system: ['cert.revoke'],
        cas: [ca('inst', null), ca('r1', 'stg'), ca('r3', 'stg'), ca('ssh', null, { isSshCa: true }), ca('prod', 'prd', { spaceName: 'Prod' })],
        spaces: [{ id: 'stg', name: 'Staging', slug: 'stg', capabilities: ['cert.revoke'] }, { id: 'prd', name: 'Prod', slug: 'prd', capabilities: ['cert.revoke'] }],
    };
    const stagingScope: Scope = { kind: 'space', spaceId: 'stg', slug: 'stg', name: 'Staging' };
    const r3Scope: Scope = { kind: 'ca', caId: 'r3', label: 'r3', spaceId: 'stg', spaceSlug: 'stg' };
    const values = (scope: Scope, acrossCas = false, caps = admin) => tokenScopeOptions(scope, caps, acrossCas).map(o => o.value);

    it('offers one CA at a time for a page token or a CMP credential, and never an SSH CA', () => {
        expect(values(ALL_SCOPE)).toEqual(['ca:inst', 'ca:r1', 'ca:r3', 'ca:prod']);
        expect(values(stagingScope)).toEqual(['ca:r1', 'ca:r3']);
    });

    it('offers the instance and every space too for a SCEP token', () => {
        expect(values(ALL_SCOPE, true)).toEqual(['instance', 'space:stg', 'space:prd', 'ca:inst', 'ca:r1', 'ca:r3', 'ca:prod']);
        expect(values(stagingScope, true)).toEqual(['space:stg', 'ca:r1', 'ca:r3']);
        expect(values(r3Scope, true)).toEqual(['ca:r3']);
        expect(values(MINE_SCOPE, true)).toEqual([]);
    });

    it('leaves out what the caller may not revoke certificates across', () => {
        const oneCa: EffectiveCapabilities = { system: [], cas: [ca('r3', 'stg'), ca('r1', 'stg', { capabilities: ['cert.view'] })], spaces: [] };
        expect(values(ALL_SCOPE, true, oneCa)).toEqual(['ca:r3']);
        expect(values(stagingScope, true, oneCa)).toEqual(['ca:r3']);
    });

    it('starts on the view\'s own CA, its space for SCEP, or the only option', () => {
        expect(defaultTokenScope(r3Scope, tokenScopeOptions(r3Scope, admin))).toBe('ca:r3');
        expect(defaultTokenScope(stagingScope, tokenScopeOptions(stagingScope, admin, true))).toBe('space:stg');
        expect(defaultTokenScope(stagingScope, tokenScopeOptions(stagingScope, admin))).toBe('');
        expect(caIdOfScope('ca:r3')).toBe('r3');
        expect(caIdOfScope('space:stg')).toBeNull();
    });

    it('stands for the only place with a plain line naming the CA by its display name, not a dropdown of one', () => {
        const oneCa: EffectiveCapabilities = { system: [], cas: [ca('r3', 'stg', { label: 'staging-r3', name: 'Staging R3 CA' })], spaces: [] };
        const [only] = tokenScopeOptions(stagingScope, oneCa);
        expect(only.name).toBe('Staging R3 CA');
        expect(soleScopeHint(stagingScope, only, true)).toBe('The only CA of this space where you can create credentials. The credential is accepted at this CA only.');
        expect(soleScopeHint(r3Scope, only, true)).toContain('The console is scoped to this CA.');
        expect(soleScopeHint(ALL_SCOPE, only, false)).toBe('The only CA where you can create credentials. The token is refused at any CA outside this.');
        const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/EnrollmentManagement.tsx'), 'utf8');
        expect(page).toContain('<p id="enroll-scope" className="py-2 text-sm text-ink">{soleScope.name}</p>');
    });

    it('names a CA by its display name, with its space, and never offers the System Signing CA', () => {
        const named: EffectiveCapabilities = {
            system: ['cert.revoke'],
            cas: [ca('r3', 'stg', { label: 'staging-r3', name: 'Staging R3 CA' }), ca('sys', null, { label: 'system-signing-ca', name: 'System Signing CA' }),
                ca('root', null, { label: 'ca3-root', name: 'CA3 Root CA' })],
            spaces: [],
        };
        const options = tokenScopeOptions(ALL_SCOPE, named, true);
        expect(options.filter(o => o.group === 'CAs').map(o => o.label)).toEqual(['Staging R3 CA (Staging)', 'CA3 Root CA']);
        expect(options.map(o => o.value)).not.toContain('ca:sys');
        expect(options.find(o => o.value === 'instance')?.caIds).toEqual(['root']);
    });

    it('names the console\'s scope by the CA\'s display name', () => {
        const cas = [{ id: 'r3', label: 'staging-r3', name: 'Staging R3 CA' }];
        expect(scopeDisplayName({ ...r3Scope, label: 'staging-r3' }, cas)).toBe('Staging R3 CA');
        expect(scopeDisplayName({ ...r3Scope, caId: 'gone', label: 'gone-ca' }, cas)).toBe('gone-ca');
        expect(scopeDisplayName(stagingScope, cas)).toBe('Staging');
    });

    it('names where a stored credential is accepted', () => {
        expect(tokenAcceptedAt({ certificateAuthorityId: 'r3' }, [{ id: 'r3', label: 'staging-r3', name: 'Staging R3 CA' }], [])).toBe('Staging R3 CA');
        const cas = [{ id: 'r3', label: 'staging-ca-r3' }];
        const spaces = [{ id: 'stg', name: 'Staging' }];
        expect(tokenAcceptedAt({ certificateAuthorityId: 'r3', spaceId: 'stg' }, cas, spaces)).toBe('staging-ca-r3');
        expect(tokenAcceptedAt({ certificateAuthorityId: 'gone', caName: 'Old CA' }, cas, spaces)).toBe('Old CA');
        expect(tokenAcceptedAt({ spaceId: 'stg' }, cas, spaces)).toBe('Staging: any of its CAs');
        expect(tokenAcceptedAt({}, cas, spaces)).toBe('CAs not in a space');
    });
});

describe('the list', () => {
    const now = new Date('2026-12-17T12:00:00Z');

    it('takes the server\'s status, and works it out the same way when there is none', () => {
        expect(credentialStatus({ status: 'UsedUp' })).toBe('UsedUp');
        expect(credentialStatus({ isRevoked: true, expiresAt: '2026-01-01T00:00:00Z' }, now)).toBe('Revoked');
        expect(credentialStatus({ expiresAt: '2026-12-16T00:00:00Z' }, now)).toBe('Expired');
        expect(credentialStatus({ expiresAt: '2027-01-01T00:00:00Z', maxUses: 1, usesRemaining: 0 }, now)).toBe('UsedUp');
        expect(credentialStatus({ expiresAt: '2027-01-01T00:00:00Z', maxUses: 0, usesRemaining: 0 }, now)).toBe('Active');
    });

    it('colors a status by what it means', () => {
        expect(STATUS_BADGE.Active.status).toBe('active');
        expect(STATUS_BADGE.Expired.status).toBe('expired');
        expect(STATUS_BADGE.Revoked.status).toBe('revoked');
        expect(STATUS_BADGE.UsedUp).toEqual({ status: 'disabled', label: 'Used up' });
    });

    it('marks a page token made before 0.4.7, and nothing else', () => {
        expect(madeBeforeNamedProfiles({ namedTarget: false, protocol: 'QR' })).toBe(true);
        expect(madeBeforeNamedProfiles({ namedTarget: false, protocol: null })).toBe(true);
        expect(madeBeforeNamedProfiles({ namedTarget: false, protocol: 'SCEP' })).toBe(false);
        expect(madeBeforeNamedProfiles({ namedTarget: false, usedForCmp: true, protocol: 'CMP' })).toBe(false);
        expect(madeBeforeNamedProfiles({ namedTarget: true, protocol: 'QR' })).toBe(false);
    });

    it('asks the server for one page of every credential, with the text to find', () => {
        expect(credentialsQuery({ page: 2, pageSize: 50, search: '  kiosk ' })).toBe('includeInactive=true&page=2&pageSize=50&search=kiosk');
        expect(credentialsQuery({ page: 0, pageSize: 25, search: '' })).toBe('includeInactive=true&page=1&pageSize=25');
    });

    it('reads a page of the answer, and counts what came when the total is missing', () => {
        expect(readCredentialsPage({ items: [{ id: 'a' }], totalCount: 7 })).toEqual({ items: [{ id: 'a' }], totalCount: 7 });
        expect(readCredentialsPage({ items: [{ id: 'a' }, { id: 'b' }] }).totalCount).toBe(2);
        expect(readCredentialsPage(null)).toEqual({ items: [], totalCount: 0 });
    });

    it('says how many uses are left, or Unlimited', () => {
        expect(usesText({ maxUses: 5, usesRemaining: 2 })).toBe('2 of 5 left');
        expect(usesText({ maxUses: 0, usesRemaining: 0 })).toBe('Unlimited');
    });
});

describe('the page', () => {
    const source = readFileSync(join(resolve(__dirname, '../../../..'), 'modularca.adminui/src/pages/EnrollmentManagement.tsx'), 'utf8').replace(/\r\n/g, '\n');

    it('says the enrollment link carries the token', () => {
        expect(source).toMatch(/TOKEN_WITH_LINK_NOTICE = \{[^}]*contain the token, so keep them as secret as the token/);
        const detail = /TOKEN_WITH_LINK_NOTICE = \{[^}]*detail: '([^']*)'/.exec(source)![1];
        expect(detail.split(/\s+/).length).toBeLessThanOrEqual(40);
    });

    it('puts the QR code label above the image, as the other values have theirs', () => {
        expect(source).toContain('<div className="mb-1"><span className="label-caps">QR code</span></div>');
    });

    it('says a restriction applies once something is added, beside "No restriction"', () => {
        expect(source).toContain("'Once a domain is added, every SAN must be a DNS name");
        expect(source).toContain("'Once a pattern is added, a CSR is accepted only when");
        expect(source).not.toContain('Every SAN must be a DNS name equal to or under one of these domains; IP, email and URI SANs are refused.');
    });

    it('shows a credential by its name in the list, and its id on one line in the quick view', () => {
        expect(source).toContain('{drawerTitle(t)}');
        expect(source).not.toContain('tokenColumnLabel');
        expect(source).toContain("{ label: 'Credential ID', value: (t) => (t.id ? <CredentialId id={t.id} /> : null) }");
        expect(source).toContain('data-mono text-xs truncate');
    });

    it('dims the number of uses while Unlimited uses is on', () => {
        expect(source).toContain('disabled={form.unlimitedUses}');
        expect(source).toContain("value={form.unlimitedUses ? '' : form.maxUses}");
    });

    it('packs the table left at its columns\' widths, with the find box in its header', () => {
        expect(source).not.toContain('xl:w-fit');
        expect(source).not.toContain('id="enroll-search"');
        expect(source).toContain('onSearchChange={setTyped}');
        expect(source).toContain('const search = useDebouncedValue(typed);');
        expect(source).toContain('.map((c) => ({ ...c, grow: false }))');
    });
});
