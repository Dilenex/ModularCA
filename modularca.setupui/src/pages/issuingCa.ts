/*
 * The Issuing CA the wizard creates under the root: its defaults, the checks the server repeats
 * (BootstrapIssuingCa.EnsureUsable), what each notice says, and the request section. The key
 * default is KeyFamilyDefaults.IssuingCaKey and the name KeyFamilyDefaults.IssuingCaName; the two
 * must agree (issuingCa.test.ts reads IssuingCaDefaultsTests.cs). No React here, so
 * tests/modularca.web.tests covers it.
 */
import { isPqcOnlyCaKey } from '@shared/pqcOnly';
import type { DefaultKeyFamilyName } from '@shared/keyFamily';
import type { SetupIssuingCa } from '@shared/generated/models';
import { isPostQuantumRoot, qualifyPqcAlgorithm, rootKeyRequest, type KeyAlgorithm } from './rootKey';
import { rootKeyFamilyChoices } from './pqcOnlySetup';

export interface IssuingCaData {
    /** Whether setup creates it; cleared, the root signs everything as before. */
    create: boolean;
    commonName: string;
    keyAlgorithm: KeyAlgorithm;
    keySize: string;
    validityYears: number;
    /** Whether the operator chose the key on the step. Until then it follows the root's. */
    keyChosen: boolean;
}

export const ISSUING_CA_DEFAULT_VALIDITY_YEARS = 10;
export const ISSUING_CA_MIN_VALIDITY_YEARS = 1;
export const ISSUING_CA_MAX_VALIDITY_YEARS = 50;

/** CaLabelRules: the pattern and the prefixes kept for bootstrap's own CAs and groups. */
const LABEL_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const RESERVED_LABEL_PREFIXES = ['system-', 'space-', 'org-'];
/** BootstrapCertCreator.SystemSigningCaName and SystemSigningCaLabel. */
const SYSTEM_CA_NAME = 'ModularCA System Signing CA';
const SYSTEM_CA_LABEL = 'system-signing-ca';

export const ISSUING_CA_PURPOSE =
    "This CA signs the certificate that protects this server's web console, so your root key isn't used for everyday signing.";

export const ISSUING_CA_CREATE_LABEL = 'Create an Issuing CA (recommended)';

export const ISSUING_CA_SKIPPED_NOTICE =
    "Without an Issuing CA, the root signs the console's certificate and everything enrolled here. "
    + 'You can add an intermediate CA later in the console.';

export const ISSUING_CA_SLH_DSA_WARNING =
    'Every certificate this CA issues carries an SLH-DSA signature of 8 to 50 KB. ML-DSA keeps certificates and connections much smaller.';

/** The organization as a generated CA name carries it: without commas, which a CA name can't contain ("Example, Inc." gives "Example Inc."). */
const organizationInName = (organization: string | null | undefined): string =>
    (organization ?? '').replace(/,/g, '').replace(/ {2,}/g, ' ').trim();

/** The Issuing CA's name when the one made from the organization would be refused (KeyFamilyDefaults.FallbackIssuingCaName). */
export const FALLBACK_ISSUING_CA_NAME = 'ModularCA Issuing CA 1';

/** The longest CA name setup takes: a certificate's common name holds at most 64 characters (KeyFamilyDefaults.CaNameLimit). */
const CA_NAME_LIMIT = 64;

/**
 * Whether setup would refuse a name it generated (KeyFamilyDefaults.GeneratedCaNameRefusal): more
 * than 64 characters, or a label that breaks the label rules (a letter outside a to z, more than
 * 63 characters) or starts with a reserved prefix.
 */
const generatedNameRefused = (name: string): boolean => {
    if (name.length > CA_NAME_LIMIT) return true;
    const label = caLabelFor(name);
    return !LABEL_PATTERN.test(label) || RESERVED_LABEL_PREFIXES.some((p) => label.startsWith(p));
};

/**
 * "{organization} Issuing CA 1", or "ModularCA Issuing CA 1" without one or when that name would
 * be refused ("Müller GmbH", "Space Systems", a long name), as KeyFamilyDefaults.IssuingCaName.
 */
export const issuingCaName = (organization: string | null | undefined): string => {
    const own = `${organizationInName(organization) || 'ModularCA'} Issuing CA 1`;
    return generatedNameRefused(own) ? FALLBACK_ISSUING_CA_NAME : own;
};

/** "{organization} Root CA", the root name the wizard fills in. */
export const rootCaName = (organization: string): string => `${organizationInName(organization)} Root CA`;

const COMMA_IN_NAME = "A CA name can't contain a comma.";

/** What the server would refuse in the root's name; null when nothing. */
export const rootNameProblem = (name: string): string | null => (name.includes(',') ? COMMA_IN_NAME : null);

/**
 * The Issuing CA key that follows a root key (KeyFamilyDefaults.IssuingCaKey): the root's own,
 * except that RSA stops at 4096 bits and an SLH-DSA root gets ML-DSA (87 for a 256-bit set, 65
 * otherwise). RSA stays RSA because SCEP needs an RSA CA.
 */
export function issuingCaKeyFor(rootFamily: KeyAlgorithm, rootVariant: string): { keyAlgorithm: KeyAlgorithm; keySize: string } {
    switch (rootFamily) {
        case 'RSA':
            return { keyAlgorithm: 'RSA', keySize: String(Math.min(Number.parseInt(rootVariant, 10) || 3072, 4096)) };
        case 'SLH-DSA':
            return { keyAlgorithm: 'ML-DSA', keySize: qualifyPqcAlgorithm('SLH-DSA', rootVariant).includes('-256') ? '87' : '65' };
        default:
            return { keyAlgorithm: rootFamily, keySize: rootVariant };
    }
}

/** The step before the operator has touched it, under the wizard's starting root and organization. */
export function initialIssuingCa(root: { keyAlgorithm: KeyAlgorithm; keySize: string }, organization = ''): IssuingCaData {
    return {
        create: true,
        commonName: organization.trim() ? issuingCaName(organization) : '',
        ...issuingCaKeyFor(root.keyAlgorithm, root.keySize),
        validityYears: ISSUING_CA_DEFAULT_VALIDITY_YEARS,
        keyChosen: false,
    };
}

/**
 * The name after the organization changes: it follows while it is still empty or the one made
 * from the previous organization name, the rule the root's name has. An edited name is kept.
 */
export function withOrganization(issuing: IssuingCaData, previousOrganization: string, organization: string): IssuingCaData {
    const generated = issuing.commonName === '' || issuing.commonName === issuingCaName(previousOrganization);
    return generated ? { ...issuing, commonName: organization.trim() ? issuingCaName(organization) : '' } : issuing;
}

/** The key after the root step changes, PQC Only included: it follows until the operator chooses one. */
export function withRootKey(issuing: IssuingCaData, root: { keyAlgorithm: KeyAlgorithm; keySize: string }): IssuingCaData {
    if (issuing.keyChosen) return issuing;
    const key = issuingCaKeyFor(root.keyAlgorithm, root.keySize);
    return key.keyAlgorithm === issuing.keyAlgorithm && key.keySize === issuing.keySize ? issuing : { ...issuing, ...key };
}

/** The label a CA name gives (BootstrapCertCreator.LabelFor): lowercase, spaces to hyphens, letters, digits and hyphens kept, hyphens trimmed. */
export function caLabelFor(name: string): string {
    const kept = name.toLowerCase().split(' ').join('-').split('').filter((c) => c === '-' || /[\p{L}\p{Nd}]/u.test(c)).join('');
    return kept.replace(/^-+|-+$/g, '');
}

/** What the server would refuse in the step, by field; empty when nothing, and always while the box is cleared. */
export interface IssuingCaProblems {
    name?: string;
    key?: string;
    validity?: string;
}

/**
 * The refusals of BootstrapIssuingCa.EnsureUsable that the wizard can judge: an empty name, one
 * with a comma, the root's or the system CA's name or label, a label the rules refuse, a key that
 * is not post-quantum under PQC Only, and a validity outside 1 to 50 years.
 */
export function issuingCaProblems(issuing: IssuingCaData, root: { commonName: string; pqcOnly: boolean }): IssuingCaProblems {
    if (!issuing.create) return {};
    const problems: IssuingCaProblems = {};
    const name = issuing.commonName.trim();
    const label = caLabelFor(name);
    const rootName = root.commonName.trim();
    if (!name) problems.name = 'Enter a name for the Issuing CA.';
    else if (name.includes(',')) problems.name = COMMA_IN_NAME;
    else if (name === rootName) problems.name = "This is the root CA's name. Give the Issuing CA its own.";
    else if (rootName && label === caLabelFor(rootName))
        problems.name = "This name gives the root CA's label. Choose a name that differs by more than case or punctuation.";
    else if (name === SYSTEM_CA_NAME || label === SYSTEM_CA_LABEL) problems.name = "This name is reserved for the instance's system CA. Choose another.";
    else if (!label) problems.name = 'This name gives an empty label. Use letters or digits.';
    else if (label.length > 63) problems.name = `This name gives a label of ${label.length} characters; the limit is 63. Shorten the name.`;
    else if (!LABEL_PATTERN.test(label)) problems.name = `This name gives the label ${label}, which may hold only a to z, 0 to 9 and hyphens.`;
    else if (RESERVED_LABEL_PREFIXES.some((p) => label.startsWith(p)))
        problems.name = `This name gives the label ${label}, which starts with a reserved prefix (system-, space-, org-). Choose another.`;

    if (root.pqcOnly && !isPqcOnlyCaKey(qualifyPqcAlgorithm(issuing.keyAlgorithm, issuing.keySize)))
        problems.key = 'PQC Only needs a post-quantum key for every CA. Choose ML-DSA, SLH-DSA or Composite ML-DSA.';

    const years = issuing.validityYears;
    if (!Number.isInteger(years) || years < ISSUING_CA_MIN_VALIDITY_YEARS || years > ISSUING_CA_MAX_VALIDITY_YEARS)
        problems.validity = `Enter a validity from ${ISSUING_CA_MIN_VALIDITY_YEARS} to ${ISSUING_CA_MAX_VALIDITY_YEARS} years.`;
    return problems;
}

export const hasIssuingCaProblems = (problems: IssuingCaProblems): boolean =>
    problems.name !== undefined || problems.key !== undefined || problems.validity !== undefined;

/**
 * The key selector's options: the root step's, with Ed25519 not called a root. A key chosen before
 * PQC Only was ticked stays listed, so the selector shows what is held and the check can say why.
 */
export function issuingCaKeyChoices(defaultFamily: DefaultKeyFamilyName, pqcOnly: boolean, current: KeyAlgorithm): { value: KeyAlgorithm; label: string }[] {
    const choices = rootKeyFamilyChoices(defaultFamily, pqcOnly)
        .map((o) => (o.value === 'Ed25519' ? { ...o, label: o.label.replace(' as a root', '') } : o));
    if (choices.some((o) => o.value === current)) return choices;
    return [{ value: current, label: `${current} (refused under PQC Only)` }, ...choices];
}

/** The amber SLH-DSA notice, for an Issuing CA with an SLH-DSA key. */
export const issuingCaSizeWarning = (family: string): string | null => (family === 'SLH-DSA' ? ISSUING_CA_SLH_DSA_WARNING : null);

/** Whether the console warning about post-quantum roots applies: the root or the Issuing CA is post-quantum. */
export const issuingCaShowsConsoleWarning = (rootFamily: string, issuing: Pick<IssuingCaData, 'create' | 'keyAlgorithm'>): boolean =>
    isPostQuantumRoot(rootFamily) || (issuing.create && isPostQuantumRoot(issuing.keyAlgorithm));

/** The cyan notice when the Issuing CA would outlive the root: it is shortened to end with it. */
export function validityClampNotice(issuingYears: number, rootYears: number): string | null {
    if (!Number.isInteger(issuingYears) || !Number.isInteger(rootYears) || rootYears < 1 || issuingYears <= rootYears) return null;
    return `Shortened to end with the root, after ${rootYears} ${rootYears === 1 ? 'year' : 'years'}.`;
}

/**
 * The cyan notice beside a ticked SCEP when the CA that would serve it has no RSA key: the Issuing
 * CA, or the root while the box is cleared. Under PQC Only SCEP is not set up and says so itself.
 */
export function scepKeyNotice(enableScep: boolean, pqcOnly: boolean, rootFamily: string, issuing: Pick<IssuingCaData, 'create' | 'keyAlgorithm'>): string | null {
    if (!enableScep || pqcOnly) return null;
    const family = issuing.create ? issuing.keyAlgorithm : rootFamily;
    if (family === 'RSA') return null;
    return `SCEP needs an RSA CA. With this ${issuing.create ? "Issuing CA's" : "root CA's"} key, SCEP stays off.`;
}

/** The CA that issues the console's certificate and enrollments, as the wizard text names it. */
export const issuerPhrase = (issuingCaCreated: boolean): string => (issuingCaCreated ? 'the Issuing CA' : 'the root CA');

/** The success view's trust notice: trust the root; the Issuing CA's certificate is said only when there is one. */
export function trustRootNotice(rootName: string, issuingCaCreated: boolean): string {
    const first = `Trust the root CA certificate, ${rootName}, on the computers that will use this server.`;
    return issuingCaCreated ? `${first} The Issuing CA's certificate doesn't need to be installed.` : first;
}

/** Where the root certificate is downloaded: {httpBaseUrl}/ca/{label}; null when plain HTTP is off (port 0). */
export function rootCertificateUrl(httpBaseUrl: string, httpPort: number, rootLabel: string): string | null {
    if (!httpPort || !rootLabel) return null;
    return `${httpBaseUrl}/ca/${encodeURIComponent(rootLabel)}`;
}

/** The step a setup refusal is about, so the review can send the operator there; null for any other. */
export function refusalStep(message: string): 'issuingCa' | 'rootCa' | null {
    if (/issuing\s?ca/i.test(message)) return 'issuingCa';
    if (/root\s?ca/i.test(message)) return 'rootCa';
    return null;
}

/** The request's issuingCa section. Cleared, only create: false, which the server reads as "the root signs". */
export function issuingCaRequest(issuing: IssuingCaData): SetupIssuingCa | { create: false } {
    if (!issuing.create) return { create: false };
    return {
        create: true,
        commonName: issuing.commonName.trim(),
        ...rootKeyRequest(issuing.keyAlgorithm, issuing.keySize || ''),
        validityYears: issuing.validityYears,
    };
}
