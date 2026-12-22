import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { Capabilities, type MsaeReadinessStep } from '@shared/generated';
import type { EffectiveCapabilities } from '@adminui/authz';
import type { Gate } from '@adminui/gates';
import { ALL_SCOPE, gateAllows } from '@adminui/scope';
import {
    actionBody, blockingConditions, checkSteps, clientDetails, clientDetailsOpenByDefault, consoleDateTime, readinessSummary, emptyTemplateForm, fixReachable, isDone,
    nextStepKey, recentEnrollments, stepAction, stepTag, waitsOnStep,
    templateCertProfiles, templateFormOf, templateRequest, templateRequestProfiles, templateSigningProfiles,
} from '@adminui/pages/windowsAutoenrollment';
import { MSAE_TEMPLATES_PATH, msaeNewTemplatePath, msaeTabPath, msaeTemplatePath, msaeTemplatesPath } from '@adminui/pages/msaeScope';
import { explainMsaeFailure } from '@adminui/pages/msaeRefusals';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const step = (key: string, state: MsaeReadinessStep['state'], items: string[] = []): MsaeReadinessStep =>
    ({ key, title: key, state, detail: `${key} detail`, items });

/**
 * Windows Autoenrollment: the checklist shows done steps on one line and makes the next one
 * stand out, two steps act in place sending only what changes, the client details and recent
 * enrollments are read from the server's answers, and the template form offers only what the
 * server accepts and never sends the retired offerToWindows.
 */
describe('the readiness checklist', () => {
    const steps = [
        step('instance-enabled', 'Pass'), step('signer', 'Pass'), step('msae-enabled', 'Fail'), step('profiles', 'Fail'),
        step('realms', 'Skip'), step('hostname', 'Warn'), step('client-policy', 'Info', ['Policy server URL: https://ca.example.com/msae/a/cep', 'Policy id: {ABC}', 'Authentication: Windows integrated (Kerberos)']),
    ];

    it('leaves the information step out of the checks and finds the next step', () => {
        expect(checkSteps(steps).map((s) => s.key)).not.toContain('client-policy');
        expect(nextStepKey(steps)).toBe('msae-enabled');
        expect(nextStepKey(steps.map((s) => (s.state === 'Fail' ? { ...s, state: 'Pass' as const } : s)))).toBe('hostname');
        expect(nextStepKey([step('a', 'Pass'), step('b', 'Skip'), step('c', 'Info')])).toBeNull();
        expect(isDone(step('a', 'Pass')) && isDone(step('b', 'Skip')) && !isDone(step('c', 'Warn'))).toBe(true);
    });

    it('shows PQC Only as a condition that blocks, set elsewhere, and not as a step to do', () => {
        const withPqc = [...steps.slice(0, 4), step('pqc-only', 'Blocked'), ...steps.slice(4)];
        expect(checkSteps(withPqc).map((s) => s.key)).not.toContain('pqc-only');
        expect(blockingConditions(withPqc).map((s) => s.key)).toEqual(['pqc-only']);
        expect(nextStepKey(withPqc)).toBe('msae-enabled');
        expect(isDone(step('pqc-only', 'Blocked'))).toBe(false);
        expect(stepAction(step('pqc-only', 'Blocked'), { realms: [] })).toBeNull();

        const named = (list: MsaeReadinessStep[], ready = false) => readinessSummary({ caName: 'Root', ready, steps: list });
        // Every step not done is counted, in parts: to do, waiting on an earlier step, to check.
        expect(named(withPqc)).toBe('Root is not ready: blocked by PQC Only; 2 to do, 1 waiting on an earlier step, 1 to check.');
        expect(named(withPqc.filter((s) => s.state !== 'Fail' && s.state !== 'Skip' && s.state !== 'Warn'))).toBe('Root is not ready: blocked by PQC Only.');
        expect(named(steps)).toBe('Root is not ready: 2 to do, 1 waiting on an earlier step, 1 to check.');
        expect(named([step('a', 'Fail'), step('b', 'Skip'), step('c', 'Skip')])).toBe('Root is not ready: 1 to do, 2 waiting on earlier steps.');
        expect(named([step('a', 'Pass')])).toBe('Root is not ready.');
        expect(named([step('a', 'Pass')], true)).toBe('Root is ready for Windows autoenrollment.');

        const page = source('pages/MsaeSetup.tsx');
        expect(page).toContain("Blocked: { pill: 'bg-warn-soft text-warn', label: 'Blocked' }");
        expect(page).toContain('{readinessSummary(readiness)}');
    });

    it('names the step a waiting step waits on, and keeps red off the To do tag', () => {
        const list = [step('instance-enabled', 'Pass'), step('realms', 'Fail'), step('realm-keys', 'Skip'), step('enrollment-identity', 'Skip'), step('other', 'Fail'), step('later', 'Skip')];
        expect(waitsOnStep(list[2], list)).toBe(2);
        expect(waitsOnStep(list[3], list)).toBe(2);
        expect(waitsOnStep(list[5], list)).toBe(5);
        expect(waitsOnStep(list[1], list)).toBeNull();
        expect(stepTag(list[2], list)).toBe('Waits on step 2');
        expect(stepTag(step('x', 'Skip'), [step('x', 'Skip')])).toBe('Waits on an earlier step');
        expect(stepTag(list[1], list)).toBe('To do');
        expect(stepTag(step('x', 'Warn'), list)).toBe('Check');
        expect(stepTag(step('x', 'Pass'), list)).toBe('Done');

        const page = source('pages/MsaeSetup.tsx');
        expect(page).not.toMatch(/Fail: \{ pill: '[^']*crit/);
        expect(page).not.toContain("label: 'Not yet'");
        expect(page).toContain('tag={stepTag(step, steps)}');
    });

    it('writes the check time as the console does, without seconds', () => {
        const at = consoleDateTime('2026-12-18T17:11:54Z');
        expect(at).toMatch(/^Dec 1[89], 2026, \d{2}:\d{2} (AM|PM)$/);
        expect(consoleDateTime(null)).toBe('-');
        const page = source('pages/MsaeSetup.tsx');
        expect(page).toContain('Checked {consoleDateTime(readiness.evaluatedAt)}');
        expect(page).not.toContain('formatTimestamp');
    });

    it('keeps the client details collapsed until the CA is ready, openable by hand, and puts a step\'s two destinations on one line of buttons', () => {
        expect(clientDetailsOpenByDefault({ ready: false })).toBe(false);
        expect(clientDetailsOpenByDefault({ ready: true })).toBe(true);
        const page = source('pages/MsaeSetup.tsx');
        expect(page).toContain('aria-expanded={detailsOpen}');
        expect(page).toContain('onClick={() => setDetailsOpenByHand(!detailsOpen)}');
        // The second destination is an outlined button, not a small link.
        expect(page).toContain('className={action ? actionButton : button}');
        expect(page).not.toContain("'text-xs text-accent-ink hover:underline' : button");
    });

    it('offers turning the CA on always, and Kerberos only once a forest is bound', () => {
        expect(stepAction(step('msae-enabled', 'Fail'), { realms: [] })).toBe('enable-msae');
        expect(stepAction(step('auth-modes', 'Fail'), { realms: [] })).toBeNull();
        expect(stepAction(step('auth-modes', 'Fail'), { realms: [{ id: 'r', realm: 'EXAMPLE.COM', dnsDomain: 'example.com', servicePrincipal: 'HTTP/ca.example.com' }] })).toBe('allow-kerberos');
        expect(stepAction(step('msae-enabled', 'Pass'), { realms: [] })).toBeNull();
    });

    it('sends only the field an action changes, so the CA keeps its other protocol settings', () => {
        expect(actionBody('enable-msae')).toEqual({ enabled: true });
        expect(actionBody('allow-kerberos')).toEqual({ msaeAllowKerberos: true });
    });

    it('sends a viewer who is not a system administrator nowhere they are refused', () => {
        // A CA administrator: the Administrator template on CA "a" alone.
        const caAdmin: EffectiveCapabilities = {
            system: [],
            cas: [{ id: 'a', label: 'a', name: 'a', isSshCa: false, spaceId: 's1', spaceName: 'Acme', spaceSlug: 'acme', capabilities: [Capabilities.CaManage, Capabilities.CertView] }],
            spaces: [],
        };
        const systemAdmin: EffectiveCapabilities = { system: [Capabilities.SystemManage, Capabilities.CaManage], cas: [], spaces: [] };
        const allowsFor = (caps: EffectiveCapabilities) => (gate: Gate | undefined) => gateAllows(caps, gate, ALL_SCOPE);
        expect(fixReachable('/settings?tab=Features', allowsFor(caAdmin))).toBe(false);
        expect(fixReachable('/spaces?tab=kerberos', allowsFor(caAdmin))).toBe(false);
        // A space's page, Kerberos realms included, is a system administrator's (App.tsx guards it with SYSTEM_ADMIN).
        expect(fixReachable('/spaces/abc?tab=kerberos', allowsFor(caAdmin))).toBe(false);
        expect(fixReachable('/authorities/protocols?ca=a', allowsFor(caAdmin))).toBe(true);
        expect(fixReachable('/settings?tab=Features', allowsFor(systemAdmin))).toBe(true);
        expect(fixReachable('/spaces/abc?tab=kerberos', allowsFor(systemAdmin))).toBe(true);
    });

    it('reads the client details off the information step, URLs and ids copyable', () => {
        expect(clientDetails(steps)).toEqual([
            { label: 'Policy server URL', value: 'https://ca.example.com/msae/a/cep', copy: true },
            { label: 'Policy id', value: '{ABC}', copy: true },
            { label: 'Authentication', value: 'Windows integrated (Kerberos)', copy: false },
        ]);
    });
});

describe('recent enrollments', () => {
    it('shows accepted and refused requests with the reason, without the 401 challenge', () => {
        const rows = recentEnrollments([
            { id: '1', timestamp: '2026-12-17T10:00:00Z', success: false, errorMessage: 'No credential presented' },
            { id: '2', timestamp: '2026-12-17T09:59:00Z', success: true, templateName: 'Workstation', callerPrincipal: 'PC1$@EXAMPLE.COM' },
            { id: '3', timestamp: '2026-12-17T09:58:00Z', success: false, templateName: 'Workstation', errorMessage: "Certificate template 'Old' is not available." },
            { id: '4', timestamp: '2026-12-17T09:57:00Z', success: false, errorMessage: 'Something else entirely', sourceIp: '192.0.2.7' },
        ]);
        expect(rows.map((r) => r.id)).toEqual(['2', '3', '4']);
        expect(rows[0]).toMatchObject({ accepted: true, template: 'Workstation', requester: 'PC1$@EXAMPLE.COM', reason: '' });
        expect(rows[1].reason).toBe('Template not offered');
        expect(rows[2]).toMatchObject({ accepted: false, reason: 'Something else entirely', requester: '192.0.2.7' });
        expect(recentEnrollments(Array.from({ length: 20 }, (_, i) => ({ id: `${i}`, success: true })))).toHaveLength(8);
    });

    it('points a refused template at the Templates tab, not the retired page', () => {
        const why = explainMsaeFailure({ errorMessage: "Certificate template 'Old' is not available.", caLabel: 'a' });
        expect(why?.link?.path).toBe('/authorities/windows/templates?ca=a');
        expect(why?.explanation).not.toMatch(/unoffered/);
    });
});

describe('templates', () => {
    const ca = { id: 'ca-a', name: 'A', spaceId: 's1', certificateId: 'cert-a' };

    it('offers the signing profiles that issue from the CA', () => {
        const profiles = [
            { id: '1', name: 'b', caId: 'ca-a', issuerId: 'cert-a' },
            { id: '2', name: 'a', caId: 'ca-b', issuerId: 'cert-b' },
            { id: '3', name: 'old', caId: 'ca-a', issuerId: 'cert-a-old' },
        ];
        expect(templateSigningProfiles(profiles, ca).map((p) => p.id)).toEqual(['1']);
        expect(templateSigningProfiles(profiles, null)).toEqual([]);
    });

    it('offers end-entity certificate profiles of the CA scope only', () => {
        const profiles = [
            { id: 'inst', name: 'instance', spaceId: null, certificateAuthorityId: null },
            { id: 'space', name: 'space', spaceId: 's1' },
            { id: 'bound', name: 'bound', spaceId: 's1', certificateAuthorityId: 'ca-a' },
            { id: 'other-bound', name: 'other bound', spaceId: 's1', certificateAuthorityId: 'ca-b' },
            { id: 'other-space', name: 'other space', spaceId: 's2' },
            { id: 'ca', name: 'ca', spaceId: 's1', isCaProfile: true },
            { id: 'infra', name: 'responder', spaceId: 's1', isInfrastructure: true },
        ];
        expect(templateCertProfiles(profiles, ca).map((p) => p.id).sort()).toEqual(['bound', 'inst', 'space']);
        expect(templateCertProfiles(profiles, { id: 'root', name: 'Root', spaceId: null }).map((p) => p.id)).toEqual(['inst']);
    });

    it('offers request profiles that are unbound or bound to the CA', () => {
        const profiles = [{ id: '1', name: 'any' }, { id: '2', name: 'mine', certificateAuthorityId: 'ca-a' }, { id: '3', name: 'theirs', certificateAuthorityId: 'ca-b' }];
        expect(templateRequestProfiles(profiles, ca).map((p) => p.id)).toEqual(['1', '2']);
    });

    it('never sends offerToWindows; an edit keeps the OID and raises the major version only when asked', () => {
        const form = { ...emptyTemplateForm('ca-a'), name: ' Workstation ', certProfileId: 'c', signingProfileId: 's', machine: false, oid: '1.2.3.4' };
        const created = templateRequest(form);
        expect(created).toMatchObject({ name: 'Workstation', caId: 'ca-a', msaeMachineType: false, msaeTemplateOid: '1.2.3.4', requestProfileId: null });
        expect(created).not.toHaveProperty('offerToWindows');

        const existing = { id: 't', name: 'Workstation', caId: 'ca-a', certProfileId: 'c', signingProfileId: 's', isEnabled: true, msaeMajorVersion: 101, msaeTemplateOid: '1.2.3.4' };
        const edit = templateFormOf(existing);
        expect(templateRequest({ ...edit, oid: '9.9' }, existing)).not.toHaveProperty('msaeTemplateOid');
        expect(templateRequest(edit, existing)).not.toHaveProperty('msaeMajorVersion');
        expect(templateRequest({ ...edit, reenroll: true }, existing).msaeMajorVersion).toBe(102);
    });
});

describe('the place of the page', () => {
    it('builds the tab, template and new-template paths', () => {
        expect(msaeTabPath('a', 'setup')).toBe('/authorities/windows/a');
        expect(msaeTabPath('a', 'templates')).toBe(msaeTemplatesPath('a'));
        expect(msaeTemplatesPath('a')).toBe('/authorities/windows/a/templates');
        expect(msaeTemplatePath('t')).toBe('/authorities/windows/templates/t');
        expect(msaeNewTemplatePath('a')).toBe('/authorities/windows/a/templates/new');
        expect(MSAE_TEMPLATES_PATH).toBe('/authorities/windows/templates');
    });

    it('has no Templates menu entry; Windows Autoenrollment is found by it', async () => {
        vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
        const { adminNavSections } = await import('@adminui/nav');
        const items = adminNavSections.flatMap((s) => s.items);
        expect(items.find((i) => i.path === '/templates')).toBeUndefined();
        expect(items.find((i) => i.path === '/authorities/windows')!.keywords).toContain('templates');
    });

    it('sends /templates to the Templates tab and titles every route of the page', () => {
        const app = source('App.tsx');
        expect(app).toContain('<Route path="/templates" element={<TemplatesRedirect />} />');
        const titles = source('components/TitleManager.tsx');
        for (const route of ['/authorities/windows', '/authorities/windows/:id', '/authorities/windows/:id/templates', '/authorities/windows/templates/:templateId']) {
            expect(titles).toContain(`['${route}',`);
        }
        expect(titles).toMatch(/\['\/', 'Dashboard'\],\s*\];\s*const ROUTE_TITLES/);
    });

    it('says Windows autoenrollment, not MSAE, and names CAs rather than labels on the page', () => {
        const page = source('pages/MsaeSetup.tsx');
        const text = page.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l) && !l.includes('import ') && !/\/api\//.test(l));
        expect(text.join('\n')).not.toMatch(/>[^<]*\bMSAE\b[^<]*</);
        expect(page).not.toContain('({ca.label})');
        expect(page).toContain('readinessSummary(readiness)');
        expect(source('pages/windowsAutoenrollment.ts')).toContain('readiness.caName');
    });
});
