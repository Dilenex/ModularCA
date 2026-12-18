import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { offersRevokeReplaced, reissueBody, reissueLabel, serviceState, type ServiceRole } from '@adminui/pages/caServiceCertificates';
import { CA_DETAIL_TABS, caDetailHref, caDetailTab, caServiceReissueLink, caServiceRoleLabel } from '@adminui/pages/caDetailTabs';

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
        expect(detail).toContain('const serviceLink = cert.caServiceUse ? caServiceReissueLink(cert.caServiceUse) : null;');
        expect(detail.match(/serviceLink\s*\?\s*<Link/g)?.length).toBe(2);
    });
});

describe('the read-only shell of a detail page', () => {
    it('shows no View/Edit toggle on an entry that cannot be edited', () => {
        expect(source('components/DetailPage.tsx')).toContain('{modeToggle && editable && (');
    });
});
