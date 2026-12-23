/*
 * PQC Only in the setup wizard: the choice on the root CA step, what it does to the root key, and
 * what the Web TLS step and the review say about the console's own certificate under it. The
 * server's rules are PqcOnlySetup (ModularCA.Bootstrap/PqcOnlySetup.cs); the wizard shows them
 * before the request is sent. No React here, so tests/modularca.web.tests covers it.
 */
import { isPqcOnlyAlgorithm } from '@shared/pqcOnly';
import { isPostQuantumRoot, rootKeyFamilyOptions, withDefaultKeyFamily, type KeyAlgorithm } from './rootKey';
import type { DefaultKeyFamilyName } from '@shared/keyFamily';

/** The label of the root step's PQC Only control. */
export const PQC_ONLY_SETUP_LABEL = 'PQC Only for the whole instance';

/** Under the control: what the mode does from setup on. */
export const PQC_ONLY_SETUP_HINT =
    'From setup on, every CA must have a post-quantum key under post-quantum CAs, and certificates must have post-quantum keys. '
    + 'SCEP is not set up and Windows autoenrollment starts off. A console certificate with an RSA or ECDSA key is the one exception.';

/**
 * The notice (cyan) under the control while it is ticked: setup lists classical algorithms in the
 * certificate profiles whatever the mode (SetupAlgorithmLists on the server), and the mode holds them.
 */
export const PQC_ONLY_CLASSICAL_HELD_NOTICE =
    'The built-in certificate profiles still list classical algorithms, but PQC Only holds them: they are grayed out and cannot be used '
    + 'until the mode is turned off in the management console.';

/** Beside the SCEP toggle while PQC Only is chosen. */
export const PQC_ONLY_SCEP_NOTE = 'Not set up under PQC Only: SCEP enrolls RSA keys only.';

/** Beside the MSAE toggle while PQC Only is chosen. */
export const PQC_ONLY_MSAE_NOTE = "Starts off under PQC Only. Turn it on later in the CA's protocol settings.";

/**
 * The root step after PQC Only is ticked or cleared. Ticking makes the default key family
 * post-quantum and pre-selects ML-DSA-65 for the root, as "Default to post-quantum keys" does;
 * clearing leaves the key and the default as they are.
 */
export function withPqcOnly<T extends { keyAlgorithm: KeyAlgorithm; keySize: string; defaultKeyFamily: DefaultKeyFamilyName }>(
    root: T, on: boolean): T & { pqcOnly: boolean } {
    return on ? { ...withDefaultKeyFamily(root, 'PostQuantum'), pqcOnly: true } : { ...root, pqcOnly: false };
}

/** The key algorithm selector's options: in a PQC Only setup only ML-DSA, SLH-DSA and Composite ML-DSA. */
export function rootKeyFamilyChoices(defaultFamily: DefaultKeyFamilyName, pqcOnly: boolean): { value: KeyAlgorithm; label: string }[] {
    const options = rootKeyFamilyOptions(defaultFamily);
    return pqcOnly ? options.filter((o) => isPostQuantumRoot(o.value)) : options;
}

/** What PQC Only makes of the console certificate's key: inside the mode, the named exception, or refused. */
export type ConsoleKeyCase = 'inside' | 'exempt' | 'refused';

/**
 * The case of a Web TLS key family as the step names it (ECDSA, RSA, Ed25519, ML-DSA, SLH-DSA):
 * a post-quantum key is inside the mode, an RSA or ECDSA key is the exception, and anything else
 * is refused by setup, as the mode would refuse to issue it.
 */
export function consoleKeyCase(family: string): ConsoleKeyCase {
    if (isPqcOnlyAlgorithm(family)) return 'inside';
    return family === 'RSA' || family === 'ECDSA' ? 'exempt' : 'refused';
}

/**
 * The one notice the Web TLS step and the review show under PQC Only for the chosen key: a notice
 * (cyan) when the key is inside the mode or the exception, a warning (amber) when setup refuses it.
 * It points at the browser warning the step shows below it (`warningBelow`; the
 * review shows none) and makes no claim of its own about browsers.
 */
export function consoleKeyNotice(family: string, warningBelow = true): { severity: 'notice' | 'warning'; text: string } {
    switch (consoleKeyCase(family)) {
        case 'inside':
            return {
                severity: 'notice',
                text: `PQC Only: a console certificate with an ${family} key is inside the mode and needs no exception: `
                    + 'it is issued and judged like any other certificate.' + (warningBelow ? ' The warning below still applies.' : ''),
            };
        case 'exempt':
            return {
                severity: 'notice',
                text: "PQC Only: a console certificate with an RSA or ECDSA key is the mode's one named exception. "
                    + 'It is issued as chosen and listed in the readiness report. Choose ML-DSA to keep it inside the mode.',
            };
        default:
            return {
                severity: 'warning',
                text: `PQC Only: an ${family} console certificate is neither post-quantum nor the RSA or ECDSA exception, `
                    + 'so the mode would refuse it and setup refuses it. Choose ECDSA, RSA or ML-DSA.',
            };
    }
}

/** The PQC Only row of the review page. */
export const pqcOnlySummary = (pqcOnly: boolean): string =>
    (pqcOnly ? 'On for the whole instance from setup' : 'Off');
