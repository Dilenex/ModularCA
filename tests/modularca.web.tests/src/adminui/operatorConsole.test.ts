import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Capabilities, type Capability } from '@shared/generated';
import type { CaCapabilities, EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, gateAllows, type Scope } from '@adminui/scope';
import { AUTHORITIES, CA_AUDIT, CA_MANAGE, CEREMONIES, SYSTEM_ADMIN } from '@adminui/gates';
import { gateOfPath } from '@adminui/linkGates';
import { mayDecide, mayIssueOrCancel } from '@adminui/pages/requestQueue';
import { mayChangeRevocation } from '@adminui/pages/serviceCertRevocation';

/**
 * Since 0.4.7 the Operator role approves ceremonies about CA keys (ca.approve) and no longer
 * manages a CA (ca.manage). What its holders see in the console follows from the capabilities
 * alone, so the role's capabilities are read from the server's own declaration, and the menu,
 * the request actions and the link gates are checked against them.
 */

const repo = resolve(__dirname, '../../../..');

/** The Operator template as ModularCA.Shared declares it, by the names of its constants. */
function operatorTemplate(): Capability[] {
    const source = readFileSync(resolve(repo, 'ModularCA.Shared/Authorization/Capabilities.cs'), 'utf8');
    const body = /OperatorTemplate\s*=\s*new\[\]\s*\{([^}]*)\}/.exec(source)?.[1];
    expect(body).toBeDefined();
    const names = body!.split(/[\s,]+/).filter(Boolean);
    return names.map((name) => {
        const value = (Capabilities as Record<string, Capability>)[name];
        expect(value, name).toBeDefined();
        return value;
    });
}

const OPERATOR = operatorTemplate();

const ca = (id: string, spaceId: string | null, isSshCa: boolean, capabilities: Capability[]): CaCapabilities => ({
    id, label: id, name: id, isSshCa, spaceId, spaceName: spaceId ? 'Acme' : '', spaceSlug: spaceId ? 'acme' : '', capabilities,
});

/** A member of the built-in system-operator group: the template at system scope, so on every CA. */
const systemOperator: EffectiveCapabilities = {
    system: OPERATOR,
    cas: [ca('acme-root', 's1', false, OPERATOR), ca('fleet-ssh', null, true, OPERATOR)],
    spaces: [],
};

/** A member of a space's operator group. */
const spaceOperator: EffectiveCapabilities = {
    system: [],
    cas: [ca('acme-root', 's1', false, OPERATOR)],
    spaces: [{ id: 's1', name: 'Acme', slug: 'acme', capabilities: OPERATOR }],
};

const acme: Scope = { kind: 'space', spaceId: 's1', slug: 'acme', name: 'Acme' };

afterEach(() => vi.unstubAllGlobals());

async function menuOf(caps: EffectiveCapabilities, scope: Scope): Promise<string[]> {
    // portal.ts reads the address the bundle was loaded under when it is first imported.
    vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
    const { adminNavSections } = await import('@adminui/nav');
    return adminNavSections.flatMap((s) => s.items).filter((i) => gateAllows(caps, i.gate, scope)).map((i) => i.name);
}

const OPERATOR_MENU = [
    'Dashboard', 'Leaf Certificates', 'Request Certificate', 'Certificate Requests', 'Certificate Inventory',
    'Post-Quantum Readiness', 'Expiry Calendar', 'Enrollment Credentials', 'Ceremonies',
];

describe('the Operator role', () => {
    it('approves ceremonies about CA keys and does not manage a CA', () => {
        expect(OPERATOR).toContain(Capabilities.CaApprove);
        expect(OPERATOR).toContain(Capabilities.CertApprove);
        expect(OPERATOR).toContain(Capabilities.CertRevoke);
        expect(OPERATOR).not.toContain(Capabilities.CaManage);
        expect(OPERATOR).not.toContain(Capabilities.SystemManage);
    });

    it('sees exactly the operator pages, at system scope and across its space', async () => {
        expect(await menuOf(systemOperator, ALL_SCOPE)).toEqual(OPERATOR_MENU);
        expect(await menuOf(spaceOperator, ALL_SCOPE)).toEqual(OPERATOR_MENU);
        expect(await menuOf(spaceOperator, acme)).toEqual(OPERATOR_MENU);
        for (const hidden of ['Compliance', 'Authorities', 'Profiles', 'CA Distribution', 'Protocol Config', 'Windows Autoenrollment', 'ACME', 'Notifications'])
            expect(await menuOf(systemOperator, ALL_SCOPE)).not.toContain(hidden);
    });

    it('is not offered a link to a page it cannot open', () => {
        for (const caps of [systemOperator, spaceOperator]) {
            expect(gateAllows(caps, gateOfPath('/authorities/manage'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/authorities/manage/acme-root?tab=keys'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/profiles/cert/p1'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/intel/compliance'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/audit?actionType=X'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/settings?tab=Certificates'), ALL_SCOPE)).toBe(false);
            expect(gateAllows(caps, gateOfPath('/ceremonies/c1'), ALL_SCOPE)).toBe(true);
            expect(gateAllows(caps, gateOfPath('/certificates/requests'), ALL_SCOPE)).toBe(true);
        }
    });
});

describe('the link gates', () => {
    it('match the routes of App.tsx, the longest prefix first', () => {
        expect(gateOfPath('/authorities/manage')).toBe(AUTHORITIES);
        expect(gateOfPath('/authorities/manage/c1')).toBe(CA_MANAGE);
        expect(gateOfPath('/authorities/protocols')).toBe(CA_MANAGE);
        expect(gateOfPath('/ceremonies')).toBe(CEREMONIES);
        expect(gateOfPath('/audit')).toBe(CA_AUDIT);
        expect(gateOfPath('/health#health-checks')).toBe(SYSTEM_ADMIN);
        expect(gateOfPath('/profilesX')).toBeUndefined();
        expect(gateOfPath('/certificates/abc')).toBeUndefined();
    });

    it('open the Ceremonies page to a holder of ca.approve, and of ca.manage, who sees the ceremonies it started', () => {
        const approver: EffectiveCapabilities = { system: [Capabilities.CaApprove], cas: [], spaces: [] };
        const manager: EffectiveCapabilities = { system: [Capabilities.CaManage], cas: [], spaces: [] };
        const requester: EffectiveCapabilities = { system: [Capabilities.CertRequest, Capabilities.CertView], cas: [], spaces: [] };
        expect(gateAllows(approver, CEREMONIES, ALL_SCOPE)).toBe(true);
        expect(gateAllows(manager, CEREMONIES, ALL_SCOPE)).toBe(true);
        expect(gateAllows(requester, CEREMONIES, ALL_SCOPE)).toBe(false);
        const spaceManager: EffectiveCapabilities = { system: [], cas: [], spaces: [{ id: 's1', name: 'Acme', slug: 'acme', capabilities: [Capabilities.CaManage] }] };
        expect(gateAllows(spaceManager, CEREMONIES, acme)).toBe(true);
        // A space administrator approves before the space has a CA.
        const spaceAdmin: EffectiveCapabilities = { system: [], cas: [], spaces: [{ id: 's1', name: 'Acme', slug: 'acme', capabilities: [Capabilities.CaApprove] }] };
        expect(gateAllows(spaceAdmin, CEREMONIES, acme)).toBe(true);
    });
});

describe('the actions on a request', () => {
    const pending = { status: 'PendingApproval', certificateAuthorityId: 'acme-root' };
    const approved = { status: 'Approved', certificateAuthorityId: 'acme-root' };

    it('offer Approve and Deny to who holds cert.approve on its CA, and Issue and Cancel to who holds cert.revoke', () => {
        const approverOnly: EffectiveCapabilities = { system: [], cas: [ca('acme-root', 's1', false, [Capabilities.CertApprove, Capabilities.CertView])] };
        const revokerOnly: EffectiveCapabilities = { system: [], cas: [ca('acme-root', 's1', false, [Capabilities.CertRevoke, Capabilities.CertView])] };
        const elsewhere: EffectiveCapabilities = { system: [], cas: [ca('other', 's1', false, [Capabilities.CertApprove, Capabilities.CertRevoke])] };

        expect(mayDecide(spaceOperator, pending)).toBe(true);
        expect(mayDecide(approverOnly, pending)).toBe(true);
        expect(mayDecide(revokerOnly, pending)).toBe(false);
        expect(mayDecide(elsewhere, pending)).toBe(false);
        expect(mayDecide(approverOnly, approved)).toBe(false);

        expect(mayIssueOrCancel(revokerOnly, approved)).toBe(true);
        expect(mayIssueOrCancel(approverOnly, approved)).toBe(false);
        expect(mayIssueOrCancel(spaceOperator, approved)).toBe(true);
        // A request whose CA is not known is decided at system scope, as the server does.
        expect(mayDecide(systemOperator, { status: 'Pending' })).toBe(true);
        expect(mayDecide(spaceOperator, { status: 'Pending' })).toBe(false);
    });
});

describe('revoking, holding or releasing a certificate', () => {
    it('is offered for a CA certificate or a CA service certificate only to who manages CAs', () => {
        expect(mayChangeRevocation({ isCA: false }, false)).toBe(true);
        expect(mayChangeRevocation({ isCA: true }, false)).toBe(false);
        expect(mayChangeRevocation({ isCA: false, caServiceUse: { caId: 'c1' } }, false)).toBe(false);
        expect(mayChangeRevocation({ isCA: true }, true)).toBe(true);
        expect(mayChangeRevocation({ isCA: false, caServiceUse: { caId: 'c1' } }, true)).toBe(true);
    });
});
