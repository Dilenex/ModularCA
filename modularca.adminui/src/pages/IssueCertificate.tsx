import React, { useCallback } from 'react';
import { Capabilities } from '@shared/generated';
import { CertificateRequestForm, type CertificateRequestEndpoints } from '../components/CertificateRequestForm';
import { KindTabStrip, useKindTabs } from '../components/KindTabs';
import { useScope } from '../context/ScopeContext';
import { useAuth } from '../context/AuthContext';
import { can, canUseSshTab } from '../authz';
import { CERT_REQUEST } from '../gates';
import { SshSignTab } from './SshCertificates';
import { TourHeading } from '../components/tour/WalkthroughButton';
import { requestCertificateBlockSets } from './requestCertificateLayout';

/**
 * The admin Issue Certificate page: the shared request form against the admin API.
 *
 * The admin API offers everything the form can show — the certificate-profile listing, the
 * validity window on both submit endpoints, and the ceiling pre-flight — so nothing is hidden.
 * Module-level so the prop keeps one identity across renders.
 */
const ADMIN_ENDPOINTS: CertificateRequestEndpoints = {
    requestProfiles: '/api/v1/admin/request-profiles',
    signingProfiles: '/api/v1/admin/signing-profiles',
    certProfiles: '/api/v1/admin/cert-profiles?isCaProfile=false',
    authorities: '/api/v1/admin/authorities/hierarchy',
    parseCsr: '/api/v1/admin/requests/parse-csr',
    validateAgainstProfile: '/api/v1/admin/requests/validate-against-profile',
    requestWithKey: '/api/v1/admin/certificates/issue-with-key',
    pkcs12: (requestId) => `/api/v1/admin/requests/${encodeURIComponent(requestId)}/pkcs12`,
    keyCms: (requestId) => `/api/v1/admin/requests/${encodeURIComponent(requestId)}/key-cms`,
    kemRecipients: '/api/v1/admin/requests/kem-recipients',
    upload: '/api/v1/admin/requests/upload',
    validityCeiling: (signingProfileId, certProfileId) =>
        `/api/v1/admin/certificates/validity-ceiling?signingProfileId=${encodeURIComponent(signingProfileId)}`
        + `&certProfileId=${encodeURIComponent(certProfileId)}`,
    keyOptions: (signingProfileId, certProfileId) =>
        `/api/v1/admin/certificates/key-options?signingProfileId=${encodeURIComponent(signingProfileId)}`
        + `&certProfileId=${encodeURIComponent(certProfileId)}`,
    // The admin list returns raw rows for the profile editor's sake; validation needs the
    // effective profile after inheritance, which is what issuance applies.
    resolvedRequestProfile: (id) => `/api/v1/admin/request-profiles/${encodeURIComponent(id)}/resolved`,
    approvalOutlook: (requestProfileId, signingProfileId, certProfileId) =>
        `/api/v1/admin/requests/approval-outlook?requestProfileId=${encodeURIComponent(requestProfileId)}`
        + `&signingProfileId=${encodeURIComponent(signingProfileId)}`
        + (certProfileId ? `&certProfileId=${encodeURIComponent(certProfileId)}` : ''),
    // When a request made by hand under the request profile needs no approver, the certificate is issued in the same call:
    // every CA the picker offers is one the caller may issue on (canUseCa below).
    oneStepIssue: true,
};

/**
 * The Request Certificate page: the X.509 request form, and on its SSH tab the Sign key form,
 * each on the card layout. Each tab is shown only to who can use it: the X.509 tab to who may
 * request a certificate in the scope, the SSH tab to who may sign on an SSH CA.
 */
const IssueCertificate: React.FC = () => {
    const { scope, allows } = useScope();
    const { capabilities } = useAuth();
    const { tabs, active, setActive } = useKindTabs({ x509: allows(CERT_REQUEST), ssh: canUseSshTab(capabilities, 'sign') });
    // One block for both tabs, so the heading and tabs keep their place when the tab changes.
    const blockSets = requestCertificateBlockSets({ x509: tabs.includes('X.509'), ssh: tabs.includes('SSH') });
    // The admin signing profile list holds what the caller may see. The admin submit endpoints
    // (requests/upload, certificates/issue-with-key) ask for cert.revoke on the signing
    // profile's CA, so the form's CA picker offers the CAs that pass that.
    const canUseCa = useCallback((caId: string) => can(capabilities, Capabilities.CertRevoke, caId), [capabilities]);
    // The heading and the tabs move with the cards of the tab shown (requestCertificateLayout.ts).
    const header = (<>
        <TourHeading title="Request Certificate" tourId={active === 'X.509' ? 'admin-request' : null} />
        <KindTabStrip tabs={tabs} active={active} onChange={setActive} />
    </>);
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {active === 'X.509' && <CertificateRequestForm mode="admin" endpoints={ADMIN_ENDPOINTS} requestsPath="/certificates/requests" embedded header={header} blockSets={blockSets} canUseCa={canUseCa} />}
            {active === 'SSH' && <SshSignTab scope={scope} header={header} blockSets={blockSets} />}
            {active === null && header}
        </div>
    );
};

export default IssueCertificate;
