/*
 * Request Certificate's cards, on both tabs, as the Synergy layout (shared/common/src/cardLayout.ts)
 * sees them. Data only, so the web tests can plan the page at any width without a browser.
 *
 * X.509: each step of the form is a card, and What These Profiles Allow sits beside Step 1. The
 * steps are wide cards with one ask, so the engine keeps them in their order in one column whose
 * edges line up, and puts the medium explainer in the column beside them where a third of the page
 * holds it (from a 1,296 px page); on a narrower page it follows the last step. The Request button,
 * with the result of a request, is static at the bottom, so it always comes after the last step.
 * SSH: the Sign key form is one medium card under the page's heading, tabs and CA key picker.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The width, in px, each card asks for.
 * - step: the widest row of fields, Step 2's and the validity step's pair of fields side by side
 *   (two of about 360 with the gap and padding). Every step asks the same, so they share a column.
 * - allowed: the profile rules as label and value lines, a label of about 140 and values of about
 *   220, with padding; a third of a 1,296 px page holds it.
 * - sshSign: the Sign key form with its three profile pickers stacked; side by side from 672 px.
 */
export const REQUEST_ASKS = { step: 800, allowed: 400, sshSign: 620 } as const;

/** What decides which steps the X.509 form shows. */
export interface RequestFormFacts {
    /** Step 3, the certificate fields: a CSR was read, or the key is made by the CA. */
    fields: boolean;
    /** The validity step: the endpoints take a validity window. */
    validity: boolean;
}

/** The X.509 tab's cards, in the form's order: Step 1, the explainer, Step 2, the fields and validity steps when shown, and the Request button. */
export function requestFormCards(facts: RequestFormFacts): CardSpec[] {
    return [
        { id: 'step-profiles', ask: REQUEST_ASKS.step },
        { id: 'allowed', ask: REQUEST_ASKS.allowed },
        { id: 'step-key', ask: REQUEST_ASKS.step },
        ...(facts.fields ? [{ id: 'step-fields', ask: REQUEST_ASKS.step }] : []),
        ...(facts.validity ? [{ id: 'step-validity', ask: REQUEST_ASKS.step }] : []),
        { id: 'submit', ask: 0, static: 'bottom' },
    ];
}

/** The X.509 tab once a request is made: its result alone, in place of the form, as wide as a step. */
export function requestResultCards(): CardSpec[] {
    return [{ id: 'result', ask: REQUEST_ASKS.step }];
}

/** The SSH tab's cards: the Sign key form once there is a CA key to sign with. */
export function sshSignCards(form: boolean): CardSpec[] {
    return form ? [{ id: 'ssh-sign', ask: REQUEST_ASKS.sshSign }] : [];
}

/** The cards of the tabs the reader has, as declared before anything is chosen, for the one block the page keeps on either tab. */
export function requestCertificateBlockSets(tabs: { x509: boolean; ssh: boolean }): CardSpec[][] {
    return [...(tabs.x509 ? [requestFormCards({ fields: false, validity: false })] : []), ...(tabs.ssh ? [sshSignCards(true)] : [])];
}
