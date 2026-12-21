import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cmpEnabledOn, cmpSignerNotice, offersRevokeReplaced, reissueBody, reissueLabel, reissueRefusal, serviceState, type ServiceRole } from '@adminui/pages/caServiceCertificates';
import {
    CA_DETAIL_TABS, caDetailHref, caDetailTab, caServiceReissueLink, caServiceRoleLabel, colonThumbprint, protocolStateOf, servedProtocolsText, servicesAttentionText,
} from '@adminui/pages/caDetailTabs';
import { issuedCounts, issuedListPath, issuedSummaryPath, issuedTotalText } from '@adminui/pages/caIssued';
import { caTabTitle, certificateTabTitle, crlScheduleTabTitle, recordTitleFor, tabTitle } from '@adminui/hooks/useRecordTitle';

/**
 * The CA page's tabs and its table of service certificates (OCSP responder, TSA signer, CMP
 * signer), and the link a certificate's page shows in place of Reissue for one of them.
 */
const source = (path: string) => readFileSync(resolve(__dirname, '../../../../modularca.adminui/src', path), 'utf8').replace(/\r\n/g, '\n');
const now = new Date('2027-01-01T00:00:00Z');
const role = (key: string, certificate: ServiceRole['certificate'] = null): ServiceRole => ({
    key, name: key, defaultProfileName: `${key} default`, chosenProfileId: null, profileId: 'p', profileName: `${key} default`, problem: null, certificate,
});
const valid = { serialNumber: '0A1B', notAfter: '2030-01-01T00:00:00Z', revoked: false };

describe('the tabs of a CA page', () => {
    it('are four, read from the address, Overview when it names none or one the page lacks', () => {
        expect(CA_DETAIL_TABS.map((t) => t.label)).toEqual(['Overview', 'Keys & Renewal', 'Services', 'Issued Certificates']);
        expect(caDetailTab('services')).toBe('services');
        expect(caDetailTab(null)).toBe('overview');
        expect(caDetailTab('Services')).toBe('overview');
        expect(caDetailHref('c-1', 'services')).toBe('/authorities/manage/c-1?tab=services');
        expect(caDetailHref('c-1')).toBe('/authorities/manage/c-1');
    });
});

describe('the state of a service certificate', () => {
    it('is valid, or broken when the CA cannot use it', () => {
        expect(serviceState(role('tsa', valid), null, now)).toEqual({ status: 'active', label: 'Valid', broken: false });
        expect(serviceState(role('tsa', { ...valid, revoked: true }), null, now)).toMatchObject({ label: 'Revoked', broken: true });
        expect(serviceState(role('tsa', { ...valid, notAfter: '2026-06-01T00:00:00Z' }), null, now)).toMatchObject({ label: 'Expired', broken: true });
        expect(serviceState(role('ocspResponder', valid), 'The responder certificate this CA points at is revoked.', now)).toMatchObject({ label: 'Refused', broken: true });
        expect(serviceState(role('tsa', valid), 'only the OCSP row reads this', now).broken).toBe(false);
    });

    it('is not a fault when a CA has no TSA or CMP signer, but is when OCSP refuses for want of a responder', () => {
        expect(serviceState(role('cmpSigner'), null, now)).toEqual({ status: 'disabled', label: 'Not issued', broken: false });
        expect(serviceState(role('ocspResponder'), 'This CA has no OCSP responder certificate.', now)).toMatchObject({ label: 'Not issued', broken: true });
        expect(reissueLabel(role('cmpSigner'))).toBe('Issue');
        expect(reissueLabel(role('cmpSigner', valid))).toBe('Reissue');
    });
});

describe('the layout of a CA page', () => {
    const page = source('pages/CaDetail.tsx');

    it('keeps one line above the tabs for what needs attention under Services, and the notices on that tab', () => {
        expect(servicesAttentionText(0)).toBeNull();
        expect(servicesAttentionText(1)).toBe('1 thing needs attention under Services');
        expect(servicesAttentionText(3)).toBe('3 things need attention under Services');
        const aboveTabs = page.slice(page.indexOf('data-tour="ca-summary"'), page.indexOf('data-tour="ca-tabs"'));
        expect(aboveTabs).toContain("selectTab('services')");
        expect(aboveTabs).not.toContain('cannot run on this CA');
        expect(aboveTabs).not.toContain('OCSP is refusing requests');
        // On the Services tab: the OCSP notice under the tab strip, the protocol notices in Protocol Configurations.
        expect(page.slice(page.indexOf("{tab === 'services' && ca.ocspResponder?.problem && (")).slice(0, 400)).toContain('OCSP is refusing requests for this CA');
        expect(page.slice(page.indexOf('protocols: () => ('), page.indexOf('ocsp: () =>'))).toContain('protocolNotices.map');
    });

    it('gives a protocol one state, and names its request, certificate and signing profile in that order', () => {
        const key = [{ reason: 'ScepRequiresRsaKey' }], disabled = [{ reason: 'CaDisabled' }];
        expect(protocolStateOf(false, key)).toEqual({ status: 'disabled', label: 'Disabled' });
        expect(protocolStateOf(true, [])).toEqual({ status: 'enabled', label: 'Enabled' });
        expect(protocolStateOf(true, key)).toEqual({ status: 'held', label: 'Cannot run' });
        // A CA that is not issuing still answers through the protocol, so it is not said to be unable to run.
        expect(protocolStateOf(true, disabled)).toEqual({ status: 'held', label: 'Not issuing' });
        expect(protocolStateOf(true, [...disabled, ...key])).toEqual({ status: 'held', label: 'Cannot run' });
        expect(page).not.toContain('>Cannot run on this CA<');
        const order = ["header: 'Request profile'", "header: 'Certificate profile'", "header: 'Signing profile'"].map((h) => page.indexOf(h));
        expect(order.every((i) => i > 0)).toBe(true);
        expect([...order].sort((a, b) => a - b)).toEqual(order);
    });

    it('spans the block with the summary, its facts in as many columns as fit, and packs the issued counts to the left', () => {
        expect(page).toContain('data-tour="ca-summary" className="grid"');
        expect(page).toContain('grid grid-cols-1 @[58rem]:grid-cols-2 @[88rem]:grid-cols-3 @[118rem]:grid-cols-4 gap-x-8');
        expect(page).not.toContain('md:grid-cols-3');
        const issued = source('components/CaIssuedCertificates.tsx');
        expect(issued).toContain('flex flex-wrap gap-x-10');
        expect(issued).not.toContain('md:grid-cols-4');
    });

    it('shows thumbprints colon-separated, as openssl prints them, with Copy', () => {
        expect(colonThumbprint('ab12cd34')).toBe('AB:12:CD:34');
        expect(colonThumbprint('AB:12:CD:34')).toBe('AB:12:CD:34');
        expect(colonThumbprint('not hex')).toBe('not hex');
        expect(page).toContain('<CopyValue text={colonThumbprint(t.value)}');
    });

    it('gives each of adopting and revoking a serial its own sentence, the red one apart', () => {
        const panel = source('components/RevokedSerialsPanel.tsx');
        const adopt = panel.indexOf(">Adopt a certificate</button>");
        const revoke = panel.indexOf(">Revoke a serial</button>");
        expect(adopt).toBeGreaterThan(0);
        expect(panel.slice(adopt, revoke)).toContain('border-t border-line pt-3');
    });

    it('says in the Authorities quick view what the row does not: OCSP, the protocols served, the CRL\'s next update', () => {
        expect(servedProtocolsText([{ protocol: 'ACME', enabled: true }, { protocol: 'EST', enabled: true }, { protocol: 'SCEP', enabled: false }], (pc) => (pc.protocol === 'EST' ? [{ reason: 'ScepRequiresRsaKey' }] : [])))
            .toBe('ACME, EST (cannot run)');
        expect(servedProtocolsText([{ protocol: 'ACME', enabled: true }], () => [{ reason: 'CaDisabled' }])).toBe('ACME (not issuing)');
        expect(servedProtocolsText([], () => [])).toBe('None enabled');
        const list = source('pages/CaManagement.tsx');
        expect(list).toContain('<DetailField label="OCSP"');
        expect(list).toContain('<DetailField label="Protocols"');
        expect(list).toContain('label="CRL Next Update"');
    });
});

describe('a CA without a CMP signer', () => {
    const cmpOn = [{ protocol: 'CMP', enabled: true }];
    it('is told so plainly, in amber, only while CMP is enabled', () => {
        expect(cmpEnabledOn({ protocolConfigs: cmpOn })).toBe(true);
        expect(cmpEnabledOn({ protocolConfigs: [{ protocol: 'CMP', enabled: false }, { protocol: 'EST', enabled: true }] })).toBe(false);
        expect(cmpSignerNotice({ protocolConfigs: [{ protocol: 'CMP', enabled: false }] })).toBeNull();
        expect(cmpSignerNotice({ protocolConfigs: [] })).toBeNull();
        expect(cmpSignerNotice({ cmpSigningCertificateId: 'c', protocolConfigs: cmpOn })).toBeNull();
        const own = cmpSignerNotice({ certificate: { carriesDigitalSignature: true }, protocolConfigs: cmpOn })!;
        expect(own.title).toBe('CMP is enabled and has no signing certificate');
        expect(own.detail).not.toMatch(/\bif\b/);
        expect(cmpSignerNotice({ certificate: { carriesDigitalSignature: false }, protocolConfigs: cmpOn })!.detail).toContain('OpenSSL-based clients reject');
        for (const n of [own, cmpSignerNotice({ protocolConfigs: cmpOn })!]) expect(`${n.title} ${n.detail}`.split(/\s+/).length).toBeLessThanOrEqual(40);
        const panel = source('components/CaServiceCertificatesPanel.tsx');
        expect(panel).toContain('{cmpNotice && <InlineNotice severity="warning" notice={cmpNotice}');
        expect(panel).not.toContain('if CMP is enabled on this CA');
    });
});

describe('the reissue of one row', () => {
    it('asks for that certificate alone, revoking the replaced one only when asked and only while it is valid', () => {
        expect(reissueBody('tsa', true)).toEqual({ reissueOcspResponder: false, reissueTsa: true, reissueCmpSigner: false, revokeSuperseded: true });
        expect(reissueBody('ocspResponder', false)).toEqual({ reissueOcspResponder: true, reissueTsa: false, reissueCmpSigner: false, revokeSuperseded: false });
        expect(offersRevokeReplaced(role('tsa', valid), now)).toBe(true);
        expect(offersRevokeReplaced(role('tsa', { ...valid, revoked: true }), now)).toBe(false);
        expect(offersRevokeReplaced(role('tsa'), now)).toBe(false);
    });

    it('starts with the replaced certificate revoked, behind the step-up the page had before', () => {
        const panel = source('components/CaServiceCertificatesPanel.tsx');
        expect(panel).toContain('setRevokeReplaced(true);');
        expect(panel).toContain('StepUpOps.ReissueInfrastructureCerts,');
        expect(panel).toContain('StepUpOps.UpdateCa,');
    });
});

describe('a certificate a CA names as a service certificate', () => {
    it('sends its page to the CA page in place of Reissue', () => {
        const current = caServiceReissueLink({ caId: 'c-1', caName: 'Acme Issuing', role: 'ocspResponder', currentKey: true });
        expect(current.to).toBe('/authorities/manage/c-1?tab=services');
        expect(current.title).toContain('OCSP responder of Acme Issuing');
        expect(caServiceReissueLink({ caId: 'c-1', caName: 'Acme Issuing', role: 'tsa', currentKey: false, generation: 1 }).to).toBe('/authorities/manage/c-1?tab=keys');
        expect(caServiceRoleLabel('cmpSigner')).toBe('CMP signer');
        const detail = source('pages/CertificateDetail.tsx');
        // Only who manages CAs is sent there; anyone else is offered neither the link nor Reissue.
        expect(detail).toContain('const serviceLink = cert.caServiceUse && managesCas ? caServiceReissueLink(cert.caServiceUse) : null;');
        expect(detail.match(/serviceLink\s*\?\s*<Link/g)?.length).toBe(2);
        expect(detail.match(/: reissuedHere && <button/g)?.length).toBe(2);
    });
});

describe('the read-only shell of a detail page', () => {
    it('shows no View/Edit toggle on an entry that cannot be edited', () => {
        expect(source('components/DetailPage.tsx')).toContain('{modeToggle && editable && (');
    });
});

describe('the Issued Certificates tab of a CA page', () => {
    it('counts what the CA issued by state from the lifecycle summary, each a link to Leaf Certificates filtered to it', () => {
        expect(issuedSummaryPath('ca 1')).toBe('/api/v1/admin/certificates/lifecycle-summary?caId=ca%201');
        expect(issuedListPath('ca-1')).toBe('/certificates?status=all&caId=ca-1');
        expect(issuedCounts({ active: 12, inExpiryWarning: 2, expired: 3, revoked: 1 }, 'ca-1')).toEqual([
            { key: 'active', label: 'Active', count: 12, to: '/certificates?status=active&caId=ca-1' },
            { key: 'expiring', label: 'Expiring', count: 2, to: '/certificates?status=expiring&caId=ca-1' },
            { key: 'expired', label: 'Expired', count: 3, to: '/certificates?status=expired&caId=ca-1' },
            { key: 'revoked', label: 'Revoked', count: 1, to: '/certificates?status=revoked&caId=ca-1' },
        ]);
        expect(issuedTotalText(0)).toBe('This CA has issued no end-entity certificate.');
        expect(issuedTotalText(1)).toBe('This CA has issued 1 end-entity certificate.');
        expect(issuedTotalText(1234)).toBe('This CA has issued 1,234 end-entity certificates.');
    });

    it('comes first on the tab, for a reader who may view the certificates, and the label is shown once', () => {
        const page = source('pages/CaDetail.tsx');
        const issued = page.slice(page.indexOf('data-tour="ca-issued"'));
        expect(issued.indexOf('<CaIssuedCertificates')).toBeLessThan(issued.indexOf('<BulkReissuePanel'));
        expect(page).toContain('can(Capabilities.CertView, ca.id)');
        expect(page).not.toContain('subtitle={ca.label');
        expect(page).toContain('<DetailField label="Label" value={ca.label} mono />');
    });
});

describe('the browser tab of a record\'s page', () => {
    it('is named after the record', () => {
        expect(caTabTitle({ name: 'Root CA', subjectDN: 'CN=Root' })).toBe('Root CA');
        expect(caTabTitle({ subjectDN: 'CN=Root' })).toBe('CN=Root');
        expect(caTabTitle(null)).toBeNull();
        expect(certificateTabTitle({ subjectDN: 'CN=www.example.test, O=Example', serialNumber: '0A' })).toBe('www.example.test');
        expect(certificateTabTitle({ subjectDN: 'O=Example', serialNumber: '0A' })).toBe('0A');
        expect(crlScheduleTabTitle('Root CA')).toBe('CRL Schedule - Root CA');
        expect(crlScheduleTabTitle(null)).toBeNull();
        expect(tabTitle('Root CA')).toBe('Root CA · ModularCA');
        expect(tabTitle(null)).toBe('ModularCA');
        expect(recordTitleFor('/authorities/manage/x')).toBeNull();
    });

    it('is set by the CA, certificate and CRL schedule pages, and the route title gives way to it', () => {
        expect(source('pages/CaDetail.tsx')).toContain('useRecordTitle(caTabTitle(ca));');
        expect(source('pages/CertificateDetail.tsx')).toContain('useRecordTitle(certificateTabTitle(cert));');
        expect(source('pages/CrlScheduleDetail.tsx')).toContain('useRecordTitle(crlScheduleTabTitle(');
        expect(source('components/TitleManager.tsx')).toContain('named ? tabTitle(named) : composeTitle(pathname)');
    });
});

describe('reissue on a CA that is not issuing', () => {
    const ocsp = (enabled: boolean) => ({ protocolConfigs: [{ protocol: 'OCSP', enabled }] });

    it('leaves every row on while the CA issues', () => {
        for (const key of ['ocspResponder', 'tsa', 'cmpSigner']) {
            expect(reissueRefusal(role(key), { isEnabled: true, issuing: true })).toBeNull();
            expect(reissueRefusal(role(key), {})).toBeNull();
        }
    });

    it('turns off the timestamp and CMP signer rows for a disabled CA and one beneath a disabled CA or space', () => {
        for (const ca of [{ isEnabled: false }, { isEnabled: true, issuing: false }]) {
            expect(reissueRefusal(role('tsa'), ca)).toBe('This CA is not issuing: only its OCSP responder certificate can be reissued');
            expect(reissueRefusal(role('cmpSigner'), ca)).toBe('This CA is not issuing: only its OCSP responder certificate can be reissued');
            expect(reissueRefusal(role('ocspResponder'), ca)).toBeNull();
        }
    });

    it('keeps the OCSP responder on while OCSP is on for the CA, and off once it is switched off', () => {
        expect(reissueRefusal(role('ocspResponder'), { isEnabled: false, ...ocsp(true) })).toBeNull();
        expect(reissueRefusal(role('ocspResponder'), { isEnabled: false, ...ocsp(false) })).toMatch(/OCSP is off/);
        expect(reissueRefusal(role('ocspResponder'), { isEnabled: true, issuing: true, ...ocsp(false) })).toBeNull();
    });

    it('is what the Services panel disables the button with and shows as its hint', () => {
        const panel = source('components/CaServiceCertificatesPanel.tsx');
        expect(panel).toContain('const refusal = reissueRefusal(r, ca);');
        expect(panel).toContain('disabled={reissuing || unsaved || !mayReissue || !!refusal}');
        expect(panel).toContain("title={!mayReissue ? 'A system operator reissues these certificates' : refusal ?? ");
    });
});
