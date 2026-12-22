import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Capabilities, type Capability } from '@shared/generated';
import { CAPABILITY_WORDS, POLICY_ROLE_WORDS, POLICY_SCOPE_WORDS } from '@shared/accessWords';
import type { CaCapabilities, EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, MINE_SCOPE, gateAllows, type Scope } from '@adminui/scope';
import { CA_MANAGE, CERTIFICATES, COMPLIANCE, SELF_REQUEST, SYSTEM_ADMIN, type Gate } from '@adminui/gates';
import { gateOfPath, mayOpenPath } from '@adminui/linkGates';
import { accessDeniedText } from '@adminui/accessDenied';
import { mayEditProtocolDefaults } from '@adminui/pages/protocolDefaultsModel';
import { mayActOnAnyCertificate, mayActOnCertificate } from '@adminui/pages/certPermissions';
import { NO_REQUESTER_ROLE_NOTICE, holdsRequesterRole } from '@adminui/pages/selfService';
import { protocolAttentionItems } from '@adminui/pages/systemHealthModel';
import { accessLabel } from '@docsui/components/apiReference';

/**
 * What the console shows an account that is not a system administrator: the Auditor, the
 * Operator and an administrator of one CA. The rule is that a role is never offered a control,
 * page or link the server refuses, and never meets a raw "Not permitted" where the page could
 * have known. The role templates are read from the server's declaration.
 */

const repo = resolve(__dirname, '../../../..');
const read = (file: string) => readFileSync(resolve(repo, file), 'utf8').replace(/\r\n/g, '\n');

function template(name: string): Capability[] {
    const body = new RegExp(`${name}\\s*=\\s*new\\[\\]\\s*\\{([^}]*)\\}`).exec(read('ModularCA.Shared/Authorization/Capabilities.cs'))?.[1];
    expect(body, name).toBeDefined();
    return body!.split(/[\s,]+/).filter(Boolean).map((n) => (Capabilities as Record<string, Capability>)[n]);
}

const AUDITOR = template('AuditorTemplate');
const OPERATOR = template('OperatorTemplate');
const ADMINISTRATOR = Object.values(Capabilities) as Capability[];

const ca = (id: string, capabilities: Capability[], spaceId = 's1'): CaCapabilities => ({
    id, label: id, name: id, isSshCa: false, spaceId, spaceName: 'Acme', spaceSlug: 'acme', capabilities,
});

const systemAuditor: EffectiveCapabilities = { system: AUDITOR, cas: [ca('a', AUDITOR), ca('b', AUDITOR)], spaces: [] };
const caAuditor: EffectiveCapabilities = { system: [], cas: [ca('a', AUDITOR)], spaces: [] };
const caOperator: EffectiveCapabilities = { system: [], cas: [ca('a', OPERATOR)], spaces: [] };
const systemOperator: EffectiveCapabilities = { system: OPERATOR, cas: [ca('a', OPERATOR), ca('b', OPERATOR)], spaces: [] };
/** An administrator of CA "a" alone: the Administrator template through that CA's group. */
const caAdmin: EffectiveCapabilities = { system: [], cas: [ca('a', ADMINISTRATOR)], spaces: [] };
const spaceAdmin: EffectiveCapabilities = { system: [], cas: [ca('a', ADMINISTRATOR)], spaces: [{ id: 's1', name: 'Acme', slug: 'acme', capabilities: ADMINISTRATOR }] };
const systemAdmin: EffectiveCapabilities = { system: ADMINISTRATOR, cas: [ca('a', ADMINISTRATOR), ca('b', ADMINISTRATOR)], spaces: [] };

const caScope: Scope = { kind: 'ca', caId: 'a', label: 'a', name: 'Lab Root', spaceId: 's1', spaceSlug: 'acme' };
const allowsFor = (caps: EffectiveCapabilities, scope: Scope = ALL_SCOPE) => (gate: Gate | undefined) => gateAllows(caps, gate, scope);

afterEach(() => vi.unstubAllGlobals());

async function nav() {
    vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
    return import('@adminui/nav');
}

describe('the self-service pages for an account with no requester role', () => {
    it('know an auditor holds none, and an operator, a CA administrator or a requester does', () => {
        expect(AUDITOR).not.toContain(Capabilities.CertRequest);
        expect(holdsRequesterRole(caAuditor)).toBe(false);
        expect(holdsRequesterRole(systemAuditor)).toBe(false);
        expect(holdsRequesterRole(caOperator)).toBe(true);
        expect(holdsRequesterRole(caAdmin)).toBe(true);
        expect(holdsRequesterRole({ system: [], cas: [ca('a', [Capabilities.CertRequest])], spaces: [] })).toBe(true);
        expect(holdsRequesterRole(null)).toBe(false);
    });

    it('say so calmly, in 20 to 40 words, naming no capability', () => {
        const words = `${NO_REQUESTER_ROLE_NOTICE.title} ${NO_REQUESTER_ROLE_NOTICE.detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(NO_REQUESTER_ROLE_NOTICE.detail).not.toMatch(/cert\.request|Not permitted/);
    });

    it('list Request Certificate, My Certificates and My Requests only for an account that may request', async () => {
        const { userNavSections } = await nav();
        const shown = (caps: EffectiveCapabilities) => userNavSections.flatMap((s) => s.items).filter((i) => gateAllows(caps, i.gate, MINE_SCOPE)).map((i) => i.name);
        const requesterPages = ['Request Certificate', 'My Certificates', 'My Requests'];
        for (const name of requesterPages) expect(userNavSections.flatMap((s) => s.items).find((i) => i.name === name)?.gate).toBe(SELF_REQUEST);
        for (const name of requesterPages) expect(shown(caAuditor)).not.toContain(name);
        for (const name of requesterPages) expect(shown(caOperator)).toContain(name);
        expect(shown(caAuditor)).toContain('Dashboard');
    });

    it('make no call the server refuses on the Dashboard, My Certificates, My Requests and Request Certificate', () => {
        const dashboard = read('modularca.adminui/src/pages/self/Dashboard.tsx');
        expect(dashboard).toContain("if (!requester) { setLoadingCerts(false); setLoadingRequests(false); return; }");
        expect(dashboard).toContain('notice={NO_REQUESTER_ROLE_NOTICE}');
        for (const [file, title] of [['MyCertificates', 'My Certificates'], ['CertificateRequests', 'My Requests'], ['RequestCertificate', 'Request Certificate']])
            expect(read(`modularca.adminui/src/pages/self/${file}.tsx`)).toContain(`<RequesterOnly title="${title}">`);
    });
});

describe('certificate actions', () => {
    it('are offered only with cert.revoke on the certificate\'s CA, as every action endpoint asks', () => {
        expect(mayActOnCertificate(caAuditor, { caId: 'a' })).toBe(false);
        expect(mayActOnCertificate(systemAuditor, { caId: 'a' })).toBe(false);
        expect(mayActOnCertificate(systemAuditor, { caId: null })).toBe(false);
        expect(mayActOnCertificate(caOperator, { caId: 'a' })).toBe(true);
        expect(mayActOnCertificate(caOperator, { caId: 'b' })).toBe(false);
        // A certificate whose CA is not known is decided at system scope, as the server decides it.
        expect(mayActOnCertificate(caOperator, { caId: null })).toBe(false);
        expect(mayActOnCertificate(systemOperator, { caId: null })).toBe(true);
        expect(mayActOnCertificate(caAdmin, { caId: 'a' })).toBe(true);
        expect(mayActOnCertificate(caAdmin, null)).toBe(false);
    });

    it('leave the bulk Revoke out for an account that may revoke nowhere', () => {
        expect(mayActOnAnyCertificate(caAuditor)).toBe(false);
        expect(mayActOnAnyCertificate(systemAuditor)).toBe(false);
        expect(mayActOnAnyCertificate(caOperator)).toBe(true);
        const certificates = read('modularca.adminui/src/pages/Certificates.tsx');
        expect(certificates).toContain('bulkActions={mayRevokeAny ? [');
        expect(certificates).toMatch(/const mayRevokeRow = \(c: any\): boolean => mayActOnCertificate\(capabilities, c\)/);
    });

    it('are hidden on the certificate\'s page and on the Dashboard for who may not take them', () => {
        const detail = read('modularca.adminui/src/pages/CertificateDetail.tsx');
        expect(detail).toContain('const mayAct = mayActOnCertificate(capabilities, cert);');
        expect(detail).toContain('const reissuedHere = !cert.caServiceUse && mayAct;');
        expect(detail).toContain('const mayRevokeHere = mayAct && mayChangeRevocation(cert, managesCas);');
        expect(detail).toContain("!cert.retiredAt && mayAct && <button");
        expect(detail).toContain('{mayAct && <button onClick={dismissWarning}');
        const dashboard = read('modularca.adminui/src/pages/Dashboard.tsx');
        expect(dashboard).toContain('{mayActOnCertificate(capabilities, item) && (<>');
        expect(dashboard.match(/certStatus\(cert\) === 'active' && mayActOnCertificate\(capabilities, cert\)/g)).toHaveLength(2);
    });

    it('carry the CA that issued the certificate, from the list and the page', () => {
        expect(read('shared/common/src/generated/models.ts')).toMatch(/export interface CertificateInfoModel \{[^}]*caId\?: string \| null;/s);
        const controller = read('ModularCA.API/Controllers/v1/Admin/AdminCertificateController.cs');
        expect(controller).toContain('CaId = pageCaMap.CaOf(c.IssuerCertificateId, c.SigningProfileId),');
        expect(controller).toContain('cert.CaId = stored == null ? null : (await IssuingCaMapAsync()).CaOf(stored.IssuerCertificateId, stored.SigningProfileId);');
    });

    it('leave the SSH certificate list as it was: its actions already ask for cert.revoke on the certificate\'s SSH CA', () => {
        expect(read('modularca.adminui/src/pages/SshCertificates.tsx')).toContain("{ label: 'Revoke', variant: 'danger', enabledFor: (c) => !c.isRevoked && mayRevokeOn(c),");
    });
});

describe('Compliance', () => {
    it('is opened by audit.view at system scope, as the server\'s SystemAuditor policy asks', () => {
        expect(COMPLIANCE).toEqual({ requires: Capabilities.AuditView });
        expect(gateAllows(systemAuditor, COMPLIANCE, ALL_SCOPE)).toBe(true);
        expect(gateAllows(systemAdmin, COMPLIANCE, ALL_SCOPE)).toBe(true);
        // The findings cover every CA, so an auditor or an administrator of one CA is not shown it.
        expect(gateAllows(caAdmin, COMPLIANCE, ALL_SCOPE)).toBe(false);
        expect(gateAllows(caAdmin, COMPLIANCE, caScope)).toBe(false);
        expect(gateAllows(caAuditor, COMPLIANCE, ALL_SCOPE)).toBe(false);
        expect(gateAllows(systemOperator, COMPLIANCE, ALL_SCOPE)).toBe(false);
        expect(read('ModularCA.API/Controllers/v1/Admin/AdminComplianceController.cs')).toContain('[Authorize(Policy = "SystemAuditor")]');
    });

    it('has the same gate in the menu, the route and every link to it', async () => {
        const { adminNavSections } = await nav();
        expect(adminNavSections.flatMap((s) => s.items).find((i) => i.path === '/intel/compliance')?.gate).toBe(COMPLIANCE);
        expect(gateOfPath('/intel/compliance?severity=Critical')).toBe(COMPLIANCE);
        expect(read('modularca.adminui/src/App.tsx')).toContain('<ProtectedRoute {...COMPLIANCE}><Compliance /></ProtectedRoute>');
    });
});

describe('Protocol Config for a CA administrator', () => {
    it('offers Defaults for New CAs only to who may change them: a system administrator, or ca.manage across the space', () => {
        expect(mayEditProtocolDefaults(caAdmin, 's1')).toBe(false);
        expect(mayEditProtocolDefaults(caAdmin, null)).toBe(false);
        expect(mayEditProtocolDefaults(spaceAdmin, 's1')).toBe(true);
        expect(mayEditProtocolDefaults(spaceAdmin, 's2')).toBe(false);
        expect(mayEditProtocolDefaults(spaceAdmin, null)).toBe(false);
        expect(mayEditProtocolDefaults(systemAdmin, null)).toBe(true);
        expect(mayEditProtocolDefaults(systemAdmin, 's1')).toBe(true);
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).toContain('const mayEditDefaults = mayEditProtocolDefaults(capabilities, defaults.spaceId);');
        expect(page).toContain('{showDefaults && mayEditDefaults && (');
    });

    it('names Settings, Features in plain text for who cannot open it', () => {
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).not.toMatch(/<Link to="\/settings/);
        expect(page).toContain('<GatedLink to="/settings?tab=Features"');
        expect(mayOpenPath(allowsFor(caAdmin, caScope), '/settings?tab=Features')).toBe(false);
        expect(mayOpenPath(allowsFor(systemAdmin), '/settings?tab=Features')).toBe(true);
    });
});

describe('links to pages the reader cannot open', () => {
    it('are judged by the page\'s own gate', () => {
        expect(mayOpenPath(allowsFor(caAdmin, caScope), '/authorities/protocols?ca=a')).toBe(true);
        expect(mayOpenPath(allowsFor(caAdmin, caScope), '/spaces/s1?tab=kerberos')).toBe(false);
        expect(mayOpenPath(allowsFor(caAuditor), '/audit?serial=01')).toBe(true);
        expect(mayOpenPath(allowsFor(caAuditor), '/users/u1')).toBe(false);
        expect(mayOpenPath(allowsFor(caAuditor), '/groups/g1')).toBe(false);
        expect(mayOpenPath(allowsFor(caOperator), '/schedules/jobs/Compliance')).toBe(false);
        // A page with no gate, such as a certificate's, is open to every reader.
        expect(mayOpenPath(allowsFor(caAuditor), '/certificates/01')).toBe(true);
    });

    it('go through one helper in the pages that name another', () => {
        const gated: Record<string, string[]> = {
            'pages/ProtocolConfig.tsx': ['/settings?tab=Features', '/enrollment'],
            'pages/CaDetail.tsx': ['/settings?tab=Certificates'],
            'pages/PostQuantumReadiness.tsx': ['/settings?tab=Certificates'],
            'components/AccessSummary.tsx': ['/groups/'],
            'components/ContinuityNoticeBanner.tsx': ['/audit'],
            'components/SshLoginNameGrants.tsx': ['/groups/', '/users/'],
            'components/SshLogLineLookup.tsx': ['/users/'],
            'pages/SshCertDetail.tsx': ['/users/'],
            'pages/SshCertificates.tsx': ['/users/'],
        };
        for (const [file, targets] of Object.entries(gated)) {
            const source = read(`modularca.adminui/src/${file}`);
            for (const target of targets) {
                const plain = new RegExp(`<Link to=\\{?[\`"]${target.replace(/[?/]/g, (c) => `\\${c}`)}`);
                expect(source, `${file} ${target}`).not.toMatch(plain);
                expect(source, file).toContain('<GatedLink to=');
            }
        }
        expect(read('modularca.adminui/src/pages/Compliance.tsx')).toContain('<GatedLink to={to}');
        expect(read('modularca.adminui/src/pages/windowsAutoenrollment.ts')).toContain('return mayOpenPath(allows, path);');
    });
});

describe('the Access Denied panel', () => {
    it('says who may open the page in plain words, never a capability\'s code name', () => {
        expect(accessDeniedText(SYSTEM_ADMIN, ALL_SCOPE)).toBe('Only a system administrator can open this page.');
        expect(accessDeniedText(COMPLIANCE, ALL_SCOPE)).toBe('Only an account that may read the audit log at system scope can open this page.');
        expect(accessDeniedText(CA_MANAGE, caScope)).toBe(`Only an account that may manage CAs on Lab Root can open this page.`);
        expect(accessDeniedText(CA_MANAGE, ALL_SCOPE)).toBe('Only an account that may manage CAs on a CA in the selected scope can open this page.');
        expect(accessDeniedText(SELF_REQUEST, MINE_SCOPE)).toBe('Only an account that may request certificates at system scope or on some CA can open this page.');
        const certificates = accessDeniedText(CERTIFICATES, ALL_SCOPE);
        for (const text of [certificates, accessDeniedText(CA_MANAGE, caScope), accessDeniedText(COMPLIANCE, ALL_SCOPE)])
            expect(text).not.toMatch(/\b(cert|ca|audit|system|profile|token|group|user|backup)\.[a-z]+\b/);
    });

    it('uses the words the documentation\'s badges use', () => {
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'SystemAdmin', capability: 'system.manage', scope: 'system' }] })).toBe(POLICY_ROLE_WORDS.SystemAdmin);
        expect(POLICY_SCOPE_WORDS.system).toBe('at system scope');
        expect(Object.keys(CAPABILITY_WORDS).sort()).toEqual((Object.values(Capabilities) as string[]).slice().sort());
        expect(read('modularca.docsui/src/components/apiReference.ts')).toContain("from '@shared/accessWords'");
        expect(read('modularca.adminui/src/components/ProtectedRoute.tsx')).toContain('<ForbiddenPanel message={accessDeniedText(gate, scope)} />');
    });
});

describe('Needs attention for a CA administrator', () => {
    const hierarchy = [
        {
            id: 'a', name: 'Lab Root', isEnabled: true,
            protocolConfigs: [{ protocol: 'est', enabled: true, certProfileNotAllowed: 'The request profile allows only Web Server.' }],
            children: [{ id: 'b', name: 'Other Issuing', isEnabled: true, protocolConfigs: [{ protocol: 'cmp', enabled: true }] }],
        },
    ];

    it('lists the protocol advisories of the CAs the account manages, as System Health does for every CA', () => {
        const all = protocolAttentionItems(hierarchy);
        expect(all.map((i) => i.key)).toEqual(['cmp-signer-b', 'profile-not-allowed-a-EST']);
        const managed = protocolAttentionItems(hierarchy, (caId) => caId === 'a');
        expect(managed.map((i) => i.text)).toEqual(['EST on Lab Root is set to a profile its request profile does not allow']);
        expect(managed[0].to).toBe('/authorities/protocols');
    });

    it('reads the hierarchy for a CA administrator and keeps the CAs it manages in scope', () => {
        const dashboard = read('modularca.adminui/src/pages/Dashboard.tsx');
        expect(dashboard).toContain('const readsOwnProtocols = !authLoading && !canSeeHealth && canOpenCa;');
        expect(dashboard).toContain('(caId) => inScope(caId) && can(capabilities, Capabilities.CaManage, caId)');
        expect(dashboard).toContain('const systemItems = canSeeHealth ? attentionItems(healthInputs) : managedProtocolItems;');
        expect(dashboard).toContain('<GatedLink to={item.to} className={actionButton} otherwise={null}>{item.linkText}</GatedLink>');
    });
});

describe('the Dashboard\'s empty Needs attention', () => {
    it('stretches with its column like any list card, with its words in the middle', () => {
        const dashboard = read('modularca.adminui/src/pages/Dashboard.tsx');
        expect(dashboard).toContain('<div className="flex-1 flex flex-col justify-center px-4 py-6 text-center">');
        expect(read('modularca.adminui/src/pages/dashboardLayout.ts')).not.toContain('noStretch');
    });
});
