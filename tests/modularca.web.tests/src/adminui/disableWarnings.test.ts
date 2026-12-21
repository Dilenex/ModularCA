import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { Capabilities } from '@shared/generated';
import {
    CA_MTLS_SIGN_IN_STOPS_WARNING, MTLS_ACKNOWLEDGEMENT_FIELD, MTLS_SIGN_IN_STOPS_CHECKBOX, MTLS_SIGN_IN_STOPS_WARNING, SPACE_DISABLE_WARNING,
    caDisableQuestion, caDisableWarning, caDisabledToast, caEnableQuestion, caEnabledToast, caServiceState, casIssuingBeneath, mayChangeCaState,
    needsMtlsAcknowledgement, spaceDisableQuestion, spaceDisabledToast,
} from '@adminui/pages/disableWarnings';

const words = (text: string) => text.trim().split(/\s+/).length;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

/** The space disable dialog says what stops and what keeps working, within the 20 to 40 word rule. */
describe('the space disable dialog', () => {
    it('says issuing stops here and beneath, client certificates stop signing in, and downloads, revocation and status keep working', () => {
        expect(spaceDisableQuestion('Branch')).toContain('stop issuing');
        expect(SPACE_DISABLE_WARNING).toContain('CAs beneath them in other spaces stop issuing too');
        expect(SPACE_DISABLE_WARNING).toContain('Client certificates they issued stop signing in');
        expect(SPACE_DISABLE_WARNING).toContain('Revocation, CRLs, OCSP and certificate downloads keep working');
        expect(SPACE_DISABLE_WARNING).not.toContain('will not be able to download');
        const total = words(spaceDisableQuestion('Branch')) + words(SPACE_DISABLE_WARNING);
        expect(total).toBeGreaterThanOrEqual(20);
        expect(total).toBeLessThanOrEqual(40);
    });

    it('counts the CAs in other spaces that stopped issuing in the message after it', () => {
        expect(spaceDisabledToast('Branch', 0)).toBe('Space "Branch" disabled.');
        expect(spaceDisabledToast('Branch', undefined)).toBe('Space "Branch" disabled.');
        expect(spaceDisabledToast('Branch', 1)).toBe('Space "Branch" disabled. 1 CA in other spaces beneath its CAs stopped issuing too.');
        expect(spaceDisabledToast('Branch', 3)).toContain('3 CAs in other spaces');
    });

    it('says how many client certificates no longer sign in', () => {
        expect(spaceDisabledToast('Branch', 0, 0)).toBe('Space "Branch" disabled.');
        expect(spaceDisabledToast('Branch', 0, 1)).toBe('Space "Branch" disabled. 1 client certificate no longer signs in.');
        expect(spaceDisabledToast('Branch', 2, 5)).toBe('Space "Branch" disabled. 2 CAs in other spaces beneath its CAs stopped issuing too. 5 client certificates no longer sign in.');
    });

    it('says how many users were signed out, and whether the administrator was one of them', () => {
        expect(spaceDisabledToast('Branch', 0, 1, 0, false)).toBe('Space "Branch" disabled. 1 client certificate no longer signs in.');
        expect(spaceDisabledToast('Branch', 0, 1, 1)).toBe('Space "Branch" disabled. 1 client certificate no longer signs in. 1 user who signed in with one was signed out.');
        expect(spaceDisabledToast('Branch', 0, 3, 2, true)).toBe(
            'Space "Branch" disabled. 3 client certificates no longer sign in. 2 users who signed in with one were signed out. You were signed out too and will be asked to sign in again.');
        expect(spaceDisabledToast('Branch', 0, 0, 'x', 'true')).toBe('Space "Branch" disabled.');
    });
});

/** The CA disable dialog names the CA, says what stops and what keeps working, and counts the CAs beneath it where known. */
describe('the CA disable dialog', () => {
    it('says issuing stops here and beneath, the certificate is not renewed, client certificates stop signing in, and revocation, status and downloads keep working', () => {
        expect(caDisableQuestion('Example Root')).toBe('Disable CA "Example Root"? It can be enabled again.');
        const warning = caDisableWarning(null);
        expect(warning).toContain('It and the CAs beneath it stop issuing');
        expect(warning).toContain('its own certificate is not renewed');
        expect(warning).toContain('client certificates issued beneath it stop signing in');
        expect(warning).toContain('Revocation, CRLs, OCSP and certificate downloads keep working');
    });

    it('stays within 20 to 40 words whatever the count', () => {
        for (const n of [null, 0, 1, 2, 12, 1234]) {
            expect(words(caDisableWarning(n))).toBeGreaterThanOrEqual(20);
            const total = words(caDisableQuestion('Branch')) + words(caDisableWarning(n));
            expect(total).toBeGreaterThanOrEqual(20);
            expect(total).toBeLessThanOrEqual(40);
        }
    });

    it('names how many CAs beneath it stop issuing', () => {
        expect(caDisableWarning(0)).toMatch(/^It stops issuing, /);
        expect(caDisableWarning(1)).toMatch(/^It and the CA beneath it stop issuing, /);
        expect(caDisableWarning(3)).toMatch(/^It and the 3 CAs beneath it stop issuing, /);
    });

    it('counts the CAs beneath that issue now, at any depth, from the hierarchy feed', () => {
        const ca = {
            id: 'root',
            children: [
                { id: 'a', issuing: true, children: [{ id: 'a1', issuing: true }, { id: 'a2', issuing: false }] },
                { id: 'b', issuing: false, children: [{ id: 'b1', issuing: false }] },
                { id: 'c' },
            ],
        };
        expect(casIssuingBeneath(ca)).toBe(3);
        expect(casIssuingBeneath({ id: 'leaf' })).toBe(0);
        expect(casIssuingBeneath({ id: 'leaf', children: null })).toBe(0);
        // A malformed feed that loops does not loop here.
        const looped: any = { id: 'x', children: [] };
        looped.children.push({ id: 'y', issuing: true, children: [looped] });
        expect(casIssuingBeneath(looped)).toBe(1);
    });

    it('reports the server\'s counts in the message after it', () => {
        expect(caDisabledToast('Root', 0)).toBe('CA "Root" disabled.');
        expect(caDisabledToast('Root', undefined, undefined)).toBe('CA "Root" disabled.');
        expect(caDisabledToast('Root', 1)).toBe('CA "Root" disabled. 1 CA beneath it stopped issuing too.');
        expect(caDisabledToast('Root', 2, 1)).toBe('CA "Root" disabled. 2 CAs beneath it stopped issuing too. 1 client certificate no longer signs in.');
        expect(caDisabledToast('Root', 0, 4)).toBe('CA "Root" disabled. 4 client certificates no longer sign in.');
    });
});

/** Enabling a CA is a plain confirm: it and the CAs beneath issue again as they were. */
describe('the CA enable dialog', () => {
    it('says the CAs beneath issue again and one disabled on its own stays disabled', () => {
        const q = caEnableQuestion('Root');
        expect(q).toContain('Enable CA "Root"?');
        expect(q).toContain('issue again as they were');
        expect(q).toContain('disabled on its own stays disabled');
    });

    it('counts the CAs beneath that issue again', () => {
        expect(caEnabledToast('Root', 0)).toBe('CA "Root" enabled.');
        expect(caEnabledToast('Root', 1)).toBe('CA "Root" enabled. 1 CA beneath it issues again.');
        expect(caEnabledToast('Root', 5)).toBe('CA "Root" enabled. 5 CAs beneath it issue again.');
    });
});

/** The CA page offers Disable or Enable to whoever the server lets change it: ca.manage at system scope and on the CA. */
describe('who may change a CA state', () => {
    it('needs ca.manage at system scope and on the CA', () => {
        const caps = (system: boolean, onCa: boolean) => (capability: string, caId?: string | null) =>
            capability === Capabilities.CaManage && (caId ? onCa : system);
        expect(mayChangeCaState(caps(true, true), 'ca-1')).toBe(true);
        expect(mayChangeCaState(caps(false, true), 'ca-1')).toBe(false);
        expect(mayChangeCaState(caps(true, false), 'ca-1')).toBe(false);
        expect(mayChangeCaState(caps(true, true), null)).toBe(false);
    });

    it('is wired on the CA page with the step-up and the acknowledgement', () => {
        const page = source('pages/CaDetail.tsx');
        expect(page).toContain('mayChangeCaState(can, ca.id)');
        expect(page).toContain('StepUpOps.UpdateCa');
        expect(page).toContain('confirmDisabled={!mtlsAcknowledged}');
        expect(page).toContain('MTLS_ACKNOWLEDGEMENT_FIELD');
        expect(source('pages/CaManagement.tsx')).not.toContain('caDisableQuestion');
    });

    it('warns of certificate sign-in stopping in the CA\'s words', () => {
        expect(CA_MTLS_SIGN_IN_STOPS_WARNING).toContain('including for enabling the CA again');
        expect(words(CA_MTLS_SIGN_IN_STOPS_WARNING)).toBeLessThanOrEqual(40);
    });
});

/** A disable that would leave certificate-required paths with no CA to vouch for anyone is acknowledged with a ticked box. */
describe('the certificate sign-in acknowledgement', () => {
    it('is asked for only on the server\'s 409 naming the field', () => {
        expect(needsMtlsAcknowledgement({ status: 409, problem: { raw: { requiresAcknowledgement: MTLS_ACKNOWLEDGEMENT_FIELD } } })).toBe(true);
        expect(needsMtlsAcknowledgement({ status: 409, problem: { raw: { error: 'other' } } })).toBe(false);
        expect(needsMtlsAcknowledgement({ status: 400, problem: { raw: { requiresAcknowledgement: MTLS_ACKNOWLEDGEMENT_FIELD } } })).toBe(false);
        expect(needsMtlsAcknowledgement(null)).toBe(false);
        expect(MTLS_ACKNOWLEDGEMENT_FIELD).toBe('acknowledgeMtlsSignInStops');
    });

    it('warns within 20 to 40 words and is ticked before the space is disabled', () => {
        expect(words(MTLS_SIGN_IN_STOPS_WARNING)).toBeGreaterThanOrEqual(20);
        expect(words(MTLS_SIGN_IN_STOPS_WARNING)).toBeLessThanOrEqual(40);
        expect(MTLS_SIGN_IN_STOPS_CHECKBOX).toMatch(/I understand/);
        const page = source('pages/SpaceDetail.tsx');
        expect(page).toContain('confirmDisabled={!mtlsAcknowledged}');
        expect(page).toContain('MTLS_ACKNOWLEDGEMENT_FIELD');
    });
});

/** A CA stopped from above reads as Not issuing, with the server's reason, never as Enabled. */
describe('a CA state', () => {
    it('is Disabled when the CA is disabled itself', () => {
        expect(caServiceState({ isEnabled: false, issuing: false, notIssuing: 'Not issuing: this CA is disabled.' }))
            .toEqual({ status: 'disabled', label: 'Disabled', title: 'Not issuing: this CA is disabled.' });
    });

    it('is Not issuing, in amber, with the reason when its space or a CA above it is disabled', () => {
        expect(caServiceState({ isEnabled: true, issuing: false, notIssuing: 'Not issuing: Example Root is disabled.' }))
            .toEqual({ status: 'held', label: 'Not issuing', title: 'Not issuing: Example Root is disabled.' });
        expect(caServiceState({ isEnabled: true, issuing: false }).title).toContain('Not issuing');
    });

    it('is Enabled while it issues, and for an older server that sends no issuing field', () => {
        expect(caServiceState({ isEnabled: true, issuing: true, notIssuing: null })).toEqual({ status: 'enabled', label: 'Enabled', title: null });
        expect(caServiceState({ isEnabled: true }).label).toBe('Enabled');
    });
});

/** Every place that shows a CA's state reads it through the one rule, and no public address is shown as unavailable. */
describe('the pages that show a CA state', () => {
    it('use caServiceState on the Authorities list, the CA page and the Dashboard', () => {
        for (const file of ['pages/CaManagement.tsx', 'pages/CaDetail.tsx', 'pages/Dashboard.tsx'])
            expect(source(file)).toContain('caServiceState(');
        expect(source('pages/CaManagement.tsx')).not.toContain("ca.isEnabled ? 'Enabled' : 'Disabled'");
        expect(source('pages/CaDetail.tsx')).toContain("title: 'This CA is not issuing'");
        expect(source('pages/SpacesAndQuotas.tsx')).toContain("' · not issuing'");
    });

    it('show every public CA address as served', () => {
        for (const file of ['pages/CaDetail.tsx', 'components/CaCertificateRenewal.tsx']) {
            expect(source(file)).not.toContain('unavailable while disabled');
            expect(source(file)).not.toContain('Public address unavailable');
        }
    });
});

describe('caDisabledToast sign-outs', () => {
    it('says how many users were signed out, and when the caller was one of them', () => {
        expect(caDisabledToast('Issuing', 0, 2, 1, false)).toBe('CA "Issuing" disabled. 2 client certificates no longer sign in. 1 user who signed in with one was signed out.');
        expect(caDisabledToast('Issuing', 0, 0, 2, true)).toContain('2 users who signed in with one were signed out. You were signed out too');
        expect(caDisabledToast('Issuing', 0, 0)).toBe('CA "Issuing" disabled.');
    });
});
