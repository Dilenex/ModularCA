import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { planCardLayout } from '@shared/cardLayout';
import { tableAskWidth } from '@shared/tableTracks';
import {
    BY_HAND_APPROVAL_LINE, BY_HAND_APPROVAL_SENTENCE, NO_APPROVAL_SENTENCE, ONE_STEP_LINE, ONE_STEP_NOT_ISSUED, ONE_STEP_UNKNOWN,
    issuesInOneStep, myRequestStatusLabel, oneStepFailure, submitButtonLabel, submittedMessage,
} from '@adminui/pages/requestOutcome';
import { NO_APPROVAL_DETAIL_NOTICE, WAITING_TO_BE_ISSUED, awaitsApproval, awaitsIssue, mayDecide, mayIssue } from '@adminui/pages/requestQueue';
import { splitUsableRequestProfiles, type RequestCa } from '@adminui/pages/requestCaPicker';
import { requestResultCards, REQUEST_ASKS } from '@adminui/pages/requestCertificateLayout';
import { requestSubmitBlock } from '@adminui/pages/requestSubmit';
import {
    MY_CERT_COLUMN_SIZES, MY_CERT_TABLE_ASK, MY_REQUESTS_TABLE_ASK, MY_REQUEST_COLUMN_SIZES, MY_SSH_TABLE_ASK, SELF_TABLE_ASK, TRUSTED_CAS_TABLE_ASK,
    SELF_DASHBOARD_ASKS, myCertificatesBlockSets, selfAcmeCards, selfDashboardCards,
} from '@adminui/pages/self/selfServiceLayout';
import { SELF_ACME_PQC_ONLY_WARNING, acmeClientWarning } from '@adminui/pages/self/selfAcme';
import type { EffectiveCapabilities } from '@adminui/authz';
import { Capabilities } from '@shared/generated';
import type { Notice } from '@shared/notifications/notice';

/**
 * Round 27, self-service: the owner's issuance rule as the console offers it (an operator issues
 * in one step under a request profile that requires no approval; a requester only ever requests),
 * the requester's wording, the request form's result and request-profile list, and the
 * self-service pages on the Synergy card layout.
 */

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const words = (text: string) => text.trim().split(/\s+/).length;

describe('one-step issuance on the management Request Certificate page', () => {
    it('is offered only on the management form, under a request profile that requires no approval, and not for an ML-KEM key', () => {
        const base = { offered: true, requestProfileChosen: true, requireApproval: false as boolean | undefined, how: 'csr' as const };
        expect(issuesInOneStep(base)).toBe(true);
        expect(issuesInOneStep({ ...base, how: 'generate' })).toBe(true);
        expect(issuesInOneStep({ ...base, offered: false })).toBe(false);
        expect(issuesInOneStep({ ...base, requestProfileChosen: false })).toBe(false);
        expect(issuesInOneStep({ ...base, requireApproval: true })).toBe(false);
        // Until the profile has said, the form only requests.
        expect(issuesInOneStep({ ...base, requireApproval: undefined })).toBe(false);
        expect(issuesInOneStep({ ...base, how: 'kem' })).toBe(false);
    });

    it('labels the button Issue Certificate when it issues and Request Certificate otherwise', () => {
        expect(submitButtonLabel('csr', true, false)).toBe('Issue Certificate');
        expect(submitButtonLabel('generate', true, false)).toBe('Generate Key & Issue Certificate');
        expect(submitButtonLabel('csr', false, false)).toBe('Request Certificate');
        expect(submitButtonLabel('generate', false, false)).toBe('Generate Key & Request Certificate');
        expect(submitButtonLabel('csr', true, true)).toBe('Issuing…');
    });

    it('says beside the button that no separate approval applies', () => {
        expect(ONE_STEP_LINE).toContain('no separate approval');
        expect(ONE_STEP_LINE).toContain('issued as soon as you submit');
    });

    it('says "Nothing was issued" only for a refusal before issuing, and otherwise where to look', () => {
        const notice = (title: string) => ({ severity: 'error', title }) as Notice;
        expect(ONE_STEP_NOT_ISSUED).toBe('Nothing was issued.');
        expect(oneStepFailure(notice('Refused'), 400).items).toEqual([ONE_STEP_NOT_ISSUED]);
        expect(oneStepFailure(notice('Not yours'), 403).items).toEqual([ONE_STEP_NOT_ISSUED]);
        expect(oneStepFailure(notice('Locked'), 503, { error: 'Locked', signer: { unlocked: false } }).items).toEqual([ONE_STEP_NOT_ISSUED]);
        expect(oneStepFailure(notice('Unavailable'), 503).items).toEqual([ONE_STEP_UNKNOWN]);
        expect(oneStepFailure(notice('Timed out'), 408).items).toEqual([ONE_STEP_UNKNOWN]);
        expect(oneStepFailure(notice('Lost'), undefined).items).toEqual([ONE_STEP_UNKNOWN]);
        expect(oneStepFailure(notice('Issued, then not found'), 500).items).toEqual([ONE_STEP_UNKNOWN]);
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain('oneStepFailure(notice, typeof err?.status === \'number\' ? err.status : undefined, err?.problem?.raw)');
    });

    it('posts with issue=true only when it issues, and the admin endpoints offer it', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain('oneStep ? `${endpoints.upload}?issue=true` : endpoints.upload');
        expect(form).toContain('oneStep ? `${endpoints.requestWithKey}?issue=true` : endpoints.requestWithKey');
        expect(form).toContain("offered: mode === 'admin' && !!endpoints.oneStepIssue");
        expect(source('modularca.adminui/src/pages/IssueCertificate.tsx')).toContain('oneStepIssue: true');
        expect(source('modularca.adminui/src/pages/self/RequestCertificate.tsx')).not.toContain('oneStepIssue');
    });
});

describe('the requester never sees Issue; others see Approve only where approval is needed', () => {
    const operator: EffectiveCapabilities = { system: [Capabilities.CertRevoke, Capabilities.CertApprove, Capabilities.CertRequest], cas: [] };
    const requester: EffectiveCapabilities = { system: [Capabilities.CertRequest, Capabilities.CertView], cas: [] };
    const noApproval = { status: 'Pending', requiresApproval: false };
    const needsApproval = { status: 'Pending', requiresApproval: true };

    it('reads a pending request under a no-approval profile as waiting to be issued, not for approval', () => {
        expect(awaitsIssue(noApproval)).toBe(true);
        expect(awaitsApproval(noApproval)).toBe(false);
        expect(awaitsIssue(needsApproval)).toBe(false);
        expect(awaitsApproval(needsApproval)).toBe(true);
        // An older server that does not say: as before, approval first.
        expect(awaitsApproval({ status: 'Pending' })).toBe(true);
        expect(awaitsIssue({ status: 'Approved' })).toBe(true);
        expect(awaitsIssue({ status: 'Approved', issuedCertificateId: 'x' })).toBe(false);
    });

    it('offers Issue to an operator and never to a requester, and Approve only where the profile needs it', () => {
        expect(mayIssue(operator, noApproval)).toBe(true);
        expect(mayIssue(requester, noApproval)).toBe(false);
        expect(mayDecide(operator, noApproval)).toBe(false);
        expect(mayDecide(operator, needsApproval)).toBe(true);
        expect(mayIssue(operator, needsApproval)).toBe(false);
    });

    it('names the state on the queue and on the request page', () => {
        expect(WAITING_TO_BE_ISSUED).toBe('Waiting to Be Issued');
        expect(NO_APPROVAL_DETAIL_NOTICE).toContain('no separate approval');
        const queue = source('modularca.adminui/src/pages/CertificateRequests.tsx');
        expect(queue).toContain("if (s === 'pending' && csr.requiresApproval === false) return WAITING_TO_BE_ISSUED;");
        expect(queue).toContain('const issuable = ');
        // The bulk Approve confirm is primary teal; color is for status, not for a button.
        expect(queue).not.toMatch(/bg-ok text-on-accent/);
    });
});

describe('the requester\u2019s wording', () => {
    it('states the approval rule as a sentence', () => {
        expect(NO_APPROVAL_SENTENCE).toBe('An operator issues it; no separate approval applies.');
        expect(words(NO_APPROVAL_SENTENCE)).toBeLessThanOrEqual(12);
    });

    it('says what happens next after a request, by whether the profile requires approval', () => {
        expect(submittedMessage('user', 'csr', false)).toBe(`Your certificate request has been submitted. ${NO_APPROVAL_SENTENCE}`);
        expect(submittedMessage('user', 'csr', true)).toContain('It needs approval');
        expect(submittedMessage('user', 'generate', false)).toContain('server-generated key pair');
        expect(submittedMessage('admin', 'csr', false)).toBe('Certificate request uploaded. Issue it from the Requests page.');
        expect(submittedMessage('admin', 'csr', true)).toContain('needs approval');
    });

    it('labels My Requests statuses in plain words, approval only where it is needed', () => {
        expect(myRequestStatusLabel('Pending', false)).toBe('Waiting to be issued');
        expect(myRequestStatusLabel('Pending', true)).toBe('Waiting for approval');
        expect(myRequestStatusLabel('Pending', undefined)).toBe('Waiting for approval');
        expect(myRequestStatusLabel('PendingApproval', undefined)).toBe('Waiting for approval');
        expect(myRequestStatusLabel('Approved', true)).toBe('Approved, waiting to be issued');
        expect(myRequestStatusLabel('Issued', false)).toBe('Issued');
        expect(myRequestStatusLabel('Cancelled', false)).toBe('Canceled');
        const page = source('modularca.adminui/src/pages/self/CertificateRequests.tsx');
        expect(page).toContain('myRequestStatusLabel(r.status, r.requiresApproval)');
        expect(page).not.toContain('once it is approved');
    });

    it('does not tell a held key\u2019s owner it waits for approval', () => {
        expect(source('modularca.adminui/src/components/CertificateRequestForm.tsx')).not.toMatch(/once it is approved\./);
    });
});

describe('a request made by hand under a profile EST, SCEP or CMP uses', () => {
    it('is not issued in one step and is said to need an approver other than the requester', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        // One flag, from both lists, decides one step, the badge, the outlook and the result line.
        expect(form).toContain('requiresApprovalByHand: !!(p.requiresApprovalByHand ?? p.requireApproval)');
        expect(form).toContain('requiresApprovalByHand: resolvedProfile.requireApproval || !!listedProfile?.requiresApprovalByHand');
        expect(form).toContain('requireApproval: selectedProfileObj ? needsApprover : undefined');
        expect(form).toContain('const requiresApproval = needsApprover;');
        expect(form).toContain('{needsApprover && !selectedProfileObj?.requireApproval && <FieldHint>{BY_HAND_APPROVAL_LINE}</FieldHint>}');
        expect(BY_HAND_APPROVAL_LINE).toContain('an approver other than the requester');
        expect(words(BY_HAND_APPROVAL_LINE)).toBeGreaterThanOrEqual(20);
        expect(words(BY_HAND_APPROVAL_LINE)).toBeLessThanOrEqual(40);
        expect(BY_HAND_APPROVAL_SENTENCE).toContain('an approver other than the requester');
    });

    it('the request-profile form says an unticked profile still needs one by hand where a protocol uses it', () => {
        expect(source('modularca.adminui/src/pages/profiles/RequestProfileForm.tsx'))
            .toContain('a request made by hand still needs an approver other than the requester when EST, SCEP or CMP uses this profile');
    });
});

describe('the request form', () => {
    const ca: RequestCa = { id: 'ca-1', name: 'Issuing CA', spaceId: 's1' } as RequestCa;
    const certProfile = { id: 'cp-1', name: 'TLS Server', spaceId: 's1' };

    it('offers a requester only the request profiles that name a certificate profile the CA can issue under', () => {
        const usable: { id: string; name: string; certProfiles: typeof certProfile[] } = { id: 'rp-1', name: 'Web TLS', certProfiles: [certProfile] };
        const internal = { id: 'rp-2', name: 'Device Enrollment (no profile)', certProfiles: [] };
        const split = splitUsableRequestProfiles<typeof usable>([usable, internal], ca);
        expect(split.usable.map((p) => p.name)).toEqual(['Web TLS']);
        expect(split.unusable.map((p) => p.name)).toEqual(['Device Enrollment (no profile)']);
        expect(splitUsableRequestProfiles<typeof usable>([usable], null)).toEqual({ usable: [], unusable: [] });
        expect(source('modularca.adminui/src/components/CertificateRequestForm.tsx')).toContain('Not offered on this CA: ');
    });

    it('says once, not twice, that a request profile names no certificate profile', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).not.toContain('so it cannot be used from here');
        expect(form).toContain('!offersEveryCertProfile && !requestProfileLacksCertProfile');
        expect(requestSubmitBlock({
            caChosen: true, requestProfileChosen: true, requestProfileLacksCertProfile: true,
        } as any)?.text).toBe('The request profile allows no certificate profile this CA can issue under. Ask an administrator to set one.');
    });

    it('shows the result in place of the form, as wide as a step, with Submit Another bringing the form back', () => {
        expect(requestResultCards()).toEqual([{ id: 'result', ask: REQUEST_ASKS.step }]);
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain('if (successPanel) {');
        expect(form).toContain('cards={requestResultCards()');
        expect(form).toContain('Submit Another');
    });

    it('links to the certificate an operator issued in one step', () => {
        expect(source('modularca.adminui/src/components/CertificateRequestForm.tsx')).toContain('View Certificate');
    });
});

describe('My Certificates names a post-quantum key as the management pages do', () => {
    it('reads the key through the shared formatter', () => {
        const page = source('modularca.adminui/src/pages/self/MyCertificates.tsx');
        expect(page).toContain("compositeDescription(c.keyAlgorithm || '')");
        expect(page).toContain('algorithmDisplay(cert.keyAlgorithm, cert.keySize)');
        // The server names an ML-DSA key by its parameter set (CertificateStore.ListAsync).
        expect(source('ModularCA.Core/Services/CertificateStore.cs')).toContain('KeyAlgorithmPolicy.DetectKeyAlgorithm(pubKey)');
    });
});

describe('the self-service ACME page warns under PQC Only', () => {
    it('shows an amber warning of 20 to 40 words for a CA in PQC Only, and none otherwise', () => {
        expect(acmeClientWarning({ pqcOnly: true })).toBe(SELF_ACME_PQC_ONLY_WARNING);
        expect(acmeClientWarning({ pqcOnly: false })).toBeNull();
        expect(acmeClientWarning({})).toBeNull();
        expect(acmeClientWarning(null)).toBeNull();
        expect(words(SELF_ACME_PQC_ONLY_WARNING)).toBeGreaterThanOrEqual(20);
        expect(words(SELF_ACME_PQC_ONLY_WARNING)).toBeLessThanOrEqual(40);
        expect(source('modularca.adminui/src/pages/self/AcmeDirectory.tsx')).toContain('<FieldHint tone="warn">{clientWarning}</FieldHint>');
    });
});

describe('the self-service pages on the Synergy layout', () => {
    it('sizes each table from the columns it renders', () => {
        expect(MY_CERT_TABLE_ASK).toBe(tableAskWidth(Object.values(MY_CERT_COLUMN_SIZES), { open: true }));
        expect(MY_REQUESTS_TABLE_ASK).toBe(tableAskWidth(Object.values(MY_REQUEST_COLUMN_SIZES), { open: true }));
        for (const ask of [MY_CERT_TABLE_ASK, MY_SSH_TABLE_ASK, MY_REQUESTS_TABLE_ASK, TRUSTED_CAS_TABLE_ASK]) {
            expect(ask).toBeGreaterThan(600);
            expect(ask).toBeLessThan(1400);
        }
        expect(source('modularca.adminui/src/pages/self/MyCertificates.tsx')).toContain('...MY_CERT_COLUMN_SIZES.subject');
        expect(source('modularca.adminui/src/pages/self/CertificateRequests.tsx')).toContain('...MY_REQUEST_COLUMN_SIZES.subject');
        expect(source('modularca.adminui/src/pages/self/CaInformation.tsx')).toContain('...TRUSTED_CA_COLUMN_SIZES.name');
        expect(source('modularca.adminui/src/pages/self/MySshCertificates.tsx')).toContain('...MY_SSH_COLUMN_SIZES.loginNames');
    });

    it('gives My Certificates, My Requests and Trusted CAs one width step at any page width', () => {
        for (const ask of [MY_CERT_TABLE_ASK, MY_SSH_TABLE_ASK, MY_REQUESTS_TABLE_ASK, TRUSTED_CAS_TABLE_ASK])
            expect(SELF_TABLE_ASK).toBeGreaterThanOrEqual(ask);
        const asks = myCertificatesBlockSets({ x509: true, ssh: true }).flat().map((c) => c.ask);
        expect(asks).toEqual([SELF_TABLE_ASK, SELF_TABLE_ASK]);
    });

    it('keeps one block on both tabs of My Certificates', () => {
        expect(myCertificatesBlockSets({ x509: true, ssh: true }).map((set) => set.map((c) => c.id))).toEqual([['my-certificates'], ['my-ssh-certificates']]);
        expect(myCertificatesBlockSets({ x509: true, ssh: false })).toHaveLength(1);
    });

    it('lays the Dashboard out as cards, Recent Requests among them', () => {
        const cards = selfDashboardCards({ expiring: true });
        expect(cards.map((c) => c.id)).toEqual(['expiring', 'requests']);
        expect(selfDashboardCards({ expiring: false }).map((c) => c.id)).toEqual(['requests']);
        const plan = planCardLayout(cards, 1400);
        expect(plan.cards.map((c) => c.id).sort()).toEqual(cards.map((c) => c.id).sort());
        expect(SELF_DASHBOARD_ASKS.requests).toBeGreaterThan(0);
        const page = source('modularca.adminui/src/pages/self/Dashboard.tsx');
        expect(page).toContain('<h2 className="text-sm font-semibold text-ink">Recent Requests</h2>');
        expect(page).toContain('<CardLayout header=');
    });

    it('lays the ACME page out as three cards once a CA is shown', () => {
        expect(selfAcmeCards(true).map((c) => c.id)).toEqual(['directory', 'endpoints', 'clients']);
        expect(selfAcmeCards(false)).toEqual([]);
    });

    it('puts every self-service page on the card layout', () => {
        expect(source('modularca.adminui/src/pages/self/MyCertificates.tsx')).toContain('<CardLayout header={header} blockSets={blockSets}');
        expect(source('modularca.adminui/src/pages/self/MySshCertificates.tsx')).toContain('cards={mySshCards()');
        expect(source('modularca.adminui/src/pages/self/MySshCertificates.tsx')).toContain('cards={sshSignCards(!!options)');
        expect(source('modularca.adminui/src/pages/self/CertificateRequests.tsx')).toContain('<TablePage ask={SELF_TABLE_ASK}');
        expect(source('modularca.adminui/src/pages/self/CaInformation.tsx')).toContain('<TablePage ask={SELF_TABLE_ASK}');
        expect(source('modularca.adminui/src/pages/self/AcmeDirectory.tsx')).toContain('cards={selfAcmeCards(!!selected)');
        const request = source('modularca.adminui/src/pages/self/RequestCertificate.tsx');
        expect(request).toContain('requestCertificateBlockSets(');
        expect(request).toContain('header={header} blockSets={blockSets}');
    });
});

describe('one name and one place for the self-service actions', () => {
    it('names the menu entry as the page is titled', () => {
        const nav = source('modularca.adminui/src/nav.ts');
        expect(nav).toContain("{ name: 'My Requests', path: '/requests'");
        expect(nav).not.toContain("'Request Status'");
        expect(source('modularca.adminui/src/pages/self/CertificateRequests.tsx')).toContain('>My Requests</h1>');
    });

    it('puts + New in the table header on My Certificates and My Requests', () => {
        const certs = source('modularca.adminui/src/pages/self/MyCertificates.tsx');
        const requests = source('modularca.adminui/src/pages/self/CertificateRequests.tsx');
        expect(certs).toContain('toolbarAction={newAction}');
        expect(certs).toContain('<NewButton');
        expect(certs).not.toContain('Request New');
        expect(requests).toContain('toolbarAction={<NewButton what="certificate request"');
        expect(requests).not.toContain('New Request');
    });

    it('uses the three button styles on a certificate row and in the renewal dialog', () => {
        const certs = source('modularca.adminui/src/pages/self/MyCertificates.tsx');
        expect(certs).not.toMatch(/bg-ok/);
        expect(certs).toContain('className={`${actionButtonDanger} ml-auto`}');
        expect(certs).toContain('<button onClick={() => handleRenew(cert)} className={actionButton}>Renew</button>');
        const trusted = source('modularca.adminui/src/pages/self/CaInformation.tsx');
        expect(trusted).toContain('className={actionButton}>PEM</button>');
    });
});

describe('the spaces pages\u2019 buttons', () => {
    it('use the three button styles, with no green button', () => {
        for (const page of ['SpaceDetail.tsx', 'SpacesAndQuotas.tsx']) {
            const text = source(`modularca.adminui/src/pages/${page}`);
            expect(text).not.toMatch(/bg-ok text-on-accent|hover:bg-ok-hover/);
        }
        expect(source('modularca.adminui/src/pages/SpacesAndQuotas.tsx')).toContain('<button type="submit" disabled={creating} className={actionButtonPrimary}>');
    });
});

describe('the guides\u2019 names for the self-service pages', () => {
    it('say My Requests and + New, and who issues', () => {
        const docs = ['UserUiGuide.tsx', 'QuickStartSelfService.tsx', 'AdminUiGuide.tsx'].map(p => source(`modularca.docsui/src/pages/${p}`));
        for (const text of docs) {
            expect(text).not.toContain('Request Status');
            expect(text).not.toMatch(/Request New|New Request\b/);
        }
        expect(docs[0]).toContain('Here you request a certificate; you do not issue it.');
        expect(docs[1]).toContain('You request; you do not issue.');
        const guide = source('modularca.docsui/src/pages/ConsoleGuide.tsx');
        expect(guide).toContain('A requester only requests; the Requester role cannot issue.');
        for (const text of [guide, source('modularca.docsui/src/pages/CertIssuanceFlow.tsx')]) {
            expect(text).not.toContain('empty default means the longest');
            expect(text).toContain('an empty default means 365 days, capped by the profile&apos;s longest');
        }
    });
});
