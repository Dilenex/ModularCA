import { TourHeading } from '../../components/tour/WalkthroughButton';
import React from 'react';
import { CertificateRequestForm, type CertificateRequestEndpoints } from '../../components/CertificateRequestForm';
import { KindTabStrip, useKindTabs } from '../../components/KindTabs';
import { useAuth } from '../../context/AuthContext';
import { canUseSshTab } from '../../authz';
import { MySshRequestTab } from './MySshCertificates';
import { RequesterOnly } from '../../components/RequesterOnly';
import { requestCertificateBlockSets } from '../requestCertificateLayout';

/**
 * The user portal's Request Certificate page: the shared request form against the user API.
 *
 * `/api/v1/user` has no cert-profiles listing and no validity-ceiling endpoint, and its upload
 * and request-with-key handlers take no validity window, so those endpoints are left out and
 * the form's `user` mode hides the validity window and offers the certificate profiles each
 * request profile names. Module-level so the prop keeps one identity across renders.
 */
const USER_ENDPOINTS: CertificateRequestEndpoints = {
    requestProfiles: '/api/v1/user/request-profiles',
    signingProfiles: '/api/v1/user/signing-profiles',
    parseCsr: '/api/v1/user/requests/parse-csr',
    validateAgainstProfile: '/api/v1/user/requests/validate-against-profile',
    requestWithKey: '/api/v1/user/requests/request-with-key',
    pkcs12: (requestId) => `/api/v1/user/requests/${encodeURIComponent(requestId)}/pkcs12`,
    keyCms: (requestId) => `/api/v1/user/requests/${encodeURIComponent(requestId)}/key-cms`,
    kemRecipients: '/api/v1/user/requests/kem-recipients',
    upload: '/api/v1/user/requests/upload',
    kemChallenge: '/api/v1/user/requests/kem/challenge',
    kemRequest: '/api/v1/user/requests/kem',
    keyOptions: (signingProfileId, certProfileId) =>
        `/api/v1/user/requests/key-options?signingProfileId=${encodeURIComponent(signingProfileId)}`
        + `&certProfileId=${encodeURIComponent(certProfileId)}`,
};

/**
 * The self-service Request Certificate page: the X.509 request form, and for a reader who may
 * request from an SSH CA an SSH tab with the SSH request form. A reader with no SSH tab sees no
 * tab strip.
 */
const RequestCertificate: React.FC = () => {
    const { capabilities } = useAuth();
    const { tabs, active, setActive } = useKindTabs({ x509: true, ssh: canUseSshTab(capabilities, 'selfRequest') });
    // One block for both tabs, so the heading and tabs keep their place when the tab changes; the
    // heading and tabs move with the cards of the tab shown (requestCertificateLayout.ts).
    const blockSets = requestCertificateBlockSets({ x509: tabs.includes('X.509'), ssh: tabs.includes('SSH') });
    const header = (<>
        <TourHeading title="Request Certificate" tourId={active === 'X.509' ? 'self-request' : null} />
        <KindTabStrip tabs={tabs} active={active} onChange={setActive} />
    </>);
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {active === 'X.509' && <CertificateRequestForm mode="user" endpoints={USER_ENDPOINTS} requestsPath="/requests" embedded header={header} blockSets={blockSets} />}
            {active === 'SSH' && <MySshRequestTab header={header} blockSets={blockSets} />}
            {active === null && header}
        </div>
    );
};

/** The page, for an account that holds a requester role anywhere; any other account reads a notice (RequesterOnly). */
const RequestCertificatePage: React.FC = () => <RequesterOnly title="Request Certificate"><RequestCertificate /></RequesterOnly>;

export default RequestCertificatePage;
