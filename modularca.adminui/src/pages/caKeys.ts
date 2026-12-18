/**
 * What the Keys panel of a CA derives from `GET /api/v1/admin/authorities/{caId}/keys`: the
 * badge of each key generation and link certificate, which re-key actions are offered, and the
 * warnings a re-key answered 409 with. Free of React so the web tests cover it.
 */
import { isPqcOnlyCaKey } from '@shared/pqcOnly';
import { POST_QUANTUM_DEFAULT_ALGORITHM } from '@shared/keyFamily';
import { caKeyAlgorithmGroups, type CaKeyOptionGroup } from './caKeyChoice';
import { isRootCa } from './caRenewal';
import { localDay } from './listDisplay';

/** A link certificate of a root re-key, as the keys answer carries it. */
export interface CaLinkRow {
    kind: string;
    certificateId: string;
    serialNumber: string;
    subjectKeyId: string;
    signerKeyId: string | null;
    notBefore: string;
    notAfter: string;
    revoked: boolean;
    withdrawnAt: string | null;
    expired: boolean;
    pem: string;
}

/** One key generation of a CA, as the keys answer carries it. */
export interface CaKeyGenerationRow {
    generation: number;
    state: string;
    keyId: string;
    keyAlgorithm: string;
    headCertificateId: string;
    headSerialNumber: string | null;
    rekeyCeremonyId: string | null;
    stagedAt: string | null;
    activatedAt: string | null;
    supersededAt: string | null;
    actor: string | null;
    linkInChains?: boolean;
    retireCeremonyId?: string | null;
    retiredAt?: string | null;
    finalCrlNumber?: number | null;
    finalCrlNextUpdate?: string | null;
    isRoot?: boolean;
    /** The system signing CA only: the key the keystores are pinned to now. */
    isSystemKey?: boolean;
    /** The system signing CA only: the key the keystores move to at the signer's next restart. */
    nextSystemKey?: boolean;
    links?: CaLinkRow[];
}

/** The label of the system signing CA, whose active key is the system key. */
export const SYSTEM_SIGNING_CA_LABEL = 'system-signing-ca';

/** Whether a CA is the system signing CA. */
export function isSystemSigningCa(ca: { label?: string | null } | null | undefined): boolean {
    return (ca?.label ?? '').toLowerCase() === SYSTEM_SIGNING_CA_LABEL;
}

/** The generation the system key is moving to, waiting for the signer's restart, if any. */
export function systemKeyMovePending(rows: readonly CaKeyGenerationRow[]): CaKeyGenerationRow | null {
    return rows.find((r) => r.nextSystemKey === true) ?? null;
}

/** Whether a key algorithm can be the system key: never a Composite ML-DSA one, which the keystore files and the journal do not take. */
export function admitsSystemKey(algorithm: string): boolean {
    return !/^MLDSA\d+-/i.test(algorithm.trim());
}

/**
 * The new-key selector of a re-key. Outside PQC Only, the Create CA panel's list under the
 * classical default. When the CA's scope is in PQC Only mode, the post-quantum algorithms only:
 * the server refuses a classical key there. For the system signing CA, a group with no key it
 * can take (the composites) is left out.
 */
export function rekeyAlgorithmGroups(pqcOnly: boolean, systemCa: boolean): CaKeyOptionGroup[] {
    return caKeyAlgorithmGroups(pqcOnly ? 'PostQuantum' : 'Classical', pqcOnly)
        .filter((group) => !systemCa || group.options.some((o) => admitsSystemKey(o.value)));
}

/** The key the re-key form holds once the scope's mode is known: ML-DSA-65 in place of a classical key under PQC Only, otherwise the one held. */
export function rekeyAlgorithmUnder(pqcOnly: boolean, algorithm: string): string {
    return pqcOnly && !isPqcOnlyCaKey(algorithm) ? POST_QUANTUM_DEFAULT_ALGORITHM : algorithm;
}

/** The sizes the re-key form offers: RSA in bits, ECDSA by curve; none for any other algorithm. */
export function rekeyKeySizes(algorithm: string): string[] {
    if (algorithm === 'RSA') return ['3072', '4096'];
    if (algorithm === 'ECDSA') return ['256', '384', '521'];
    return [];
}

/** The size a change to `algorithm` selects, as the Create CA panel does: RSA 3072, ECDSA P-384. */
export function rekeyKeySizeDefault(algorithm: string): string {
    return algorithm === 'RSA' ? '3072' : '384';
}

/** The size the re-key form shows and sends for `algorithm`: the one held when the algorithm offers it, else the algorithm's default. */
export function rekeyKeySize(algorithm: string, held: string): string {
    const sizes = rekeyKeySizes(algorithm);
    return sizes.length === 0 || sizes.includes(held) ? held : rekeyKeySizeDefault(algorithm);
}

type CaPlace = { parentCaId?: string | null; parentHidden?: boolean; spaceId?: string | null };

/**
 * Why the caller may not re-key a CA (stage, activate, abort, reconcile, retire a key, withdraw
 * or place a link), or null when the server allows it (RekeyForbiddenAsync): a system
 * administrator for a root or an instance CA, ca.manage across the space (`managesSpace`) for an
 * intermediate of a space.
 */
export function rekeyRefusal(ca: CaPlace, isSystemAdmin: boolean, managesSpace: boolean): string | null {
    if (isSystemAdmin) return null;
    if (isRootCa(ca) || !ca.spaceId) return REKEY_NEEDS_SYSTEM_ADMIN;
    return managesSpace ? null : REKEY_NEEDS_SPACE_MANAGER;
}

/**
 * Why the caller may not re-certify an intermediate, or null when the server allows it:
 * `managesScope` is ca.manage across its space, or at system scope for an instance CA.
 */
export function recertifyRefusal(ca: CaPlace, isSystemAdmin: boolean, managesScope: boolean): string | null {
    if (isSystemAdmin) return null;
    if (isRootCa(ca)) return REKEY_NEEDS_SYSTEM_ADMIN;
    return managesScope ? null : REKEY_NEEDS_SPACE_MANAGER;
}

/** Under the Keys panel of a root or an instance CA, for a CA manager the server would refuse. */
export const REKEY_NEEDS_SYSTEM_ADMIN =
    'Re-keying a root or an instance CA, retiring its keys and withdrawing its link certificates need a system administrator. You can see the keys here but not change them.';

/** Under the Keys panel of an intermediate, for a manager of this CA alone. */
export const REKEY_NEEDS_SPACE_MANAGER =
    'Re-keying this CA, retiring its keys and re-certifying it need ca.manage across its whole space. A grant on this CA alone lets you see the keys here but not change them.';

/** What the Keys and Cross-certificates panels show after an action the server accepted. */
export interface CaKeyOutcome {
    /** `ceremony`: a ceremony was opened and nothing changed yet; `incomplete`: done, with after-steps left to reconcile. */
    tone: 'done' | 'ceremony' | 'incomplete';
    message: string;
    ceremonyId: string | null;
    incomplete: string[];
}

/** The outcome of a re-key, retirement, re-certification, withdrawal or cross-certification answer; null when it says nothing. */
export function caKeyOutcome(res: unknown): CaKeyOutcome | null {
    const r = res as { message?: unknown; requiresCeremony?: unknown; ceremonyId?: unknown; incomplete?: unknown } | null | undefined;
    if (!r || typeof r !== 'object') return null;
    const message = typeof r.message === 'string' ? r.message.trim() : '';
    const incomplete = Array.isArray(r.incomplete) ? r.incomplete.filter((s): s is string => typeof s === 'string' && s.trim() !== '') : [];
    if (r.requiresCeremony === true) {
        return {
            tone: 'ceremony',
            message: `${message || 'A key ceremony was opened.'} Nothing changes until the ceremony is approved and executed.`,
            ceremonyId: typeof r.ceremonyId === 'string' && r.ceremonyId ? r.ceremonyId : null,
            incomplete: [],
        };
    }
    if (!message && incomplete.length === 0) return null;
    return { tone: incomplete.length > 0 ? 'incomplete' : 'done', message, ceremonyId: null, incomplete };
}

/** The critical warning beside a re-key of the system signing CA. */
export const SYSTEM_KEY_REKEY_WARNING =
    'This is the system signing CA. Its active key becomes the system key: every keystore file and the journal move to it at the signer\'s next restart. Back up first, and restart soon after activation.';

/** The notice while the system key waits for the signer's restart to move. */
export function systemKeyMoveNotice(generation: number): string {
    return `The system key is moving to key generation ${generation}. The signer completes the move at its next restart, before it serves. Until then the earlier key still signs the keystore files.`;
}

/** A certificate the retirement of a key revokes, as the dry run lists it. */
export interface RetirementCertificate {
    certificateId: string;
    serialNumber: string;
    subjectDN: string;
    notAfter: string;
    kind: string;
    reason: string;
    onHold: boolean;
    /** For a child CA's certificate: the unexpired certificates below it, whose chains through it stop validating. */
    validBelow?: number;
}

/** The dry run of a key's retirement: `GET /api/v1/admin/authorities/{caId}/keys/{generation}/retirement`. */
export interface RetirementPlan {
    caId: string;
    generation: number;
    state: string;
    keyId: string;
    headCertificateId: string;
    headSerialNumber: string | null;
    stillValid: RetirementCertificate[];
    /** An intermediate's own certificates over the key, revoked once the key is retired. */
    ownCertificates?: RetirementCertificate[];
    blocking: string[];
    /** The certificates below the child CA certificates the retirement revokes, all together. */
    validBelow?: number;
    finalCrlNextUpdate: string | null;
    ocspResponderNotAfter: string | null;
    requiresCeremony: boolean;
}

/** How many certificates sit below the child CA certificates a retirement revokes: the plan's total, else the sum over its certificates. */
export function retirementValidBelow(plan: Pick<RetirementPlan, 'stillValid' | 'validBelow'>): number {
    if (typeof plan.validBelow === 'number') return plan.validBelow;
    return plan.stillValid.reduce((sum, c) => sum + (c.validBelow ?? 0), 0);
}

/** The amber warning in the retirement dialog when certificates sit below the child CA certificates it revokes (20 to 40 words). */
export function oldChainsWarning(count: number): string {
    const what = count === 1 ? '1 certificate issued below the subordinate CA certificates' : `${count} certificates issued below the subordinate CA certificates`;
    return `${what} this retirement revokes still chain through them. Servers that send those older certificates fail validation: install each subordinate's current chain or reissue first.`;
}

/** The label of the checkbox that acknowledges the old chains. */
export const OLD_CHAINS_ACKNOWLEDGE = 'I understand those chains stop validating and want to retire the key.';

/** Whether the retirement dialog keeps Retire disabled: something blocks it, or old chains are not acknowledged. */
export function retireDisabled(plan: Pick<RetirementPlan, 'stillValid' | 'validBelow' | 'blocking'>, acknowledgedOldChains: boolean): boolean {
    return plan.blocking.length > 0 || (retirementValidBelow(plan) > 0 && !acknowledgedOldChains);
}

/** The body of the retire call: the acknowledgment of old chains, sent only when there are any and it was given. */
export function retireRequestBody(plan: Pick<RetirementPlan, 'stillValid' | 'validBelow'>, acknowledgedOldChains: boolean): { acknowledgeOldChains: boolean } {
    return { acknowledgeOldChains: retirementValidBelow(plan) > 0 && acknowledgedOldChains };
}

/** What a RetireCaKey ceremony says of old chains, from its parameters; null when none were counted. */
export function retireCeremonyOldChains(validBelow: unknown, acknowledged: unknown, initiator: string | null | undefined): { count: string; acknowledgment: string; acknowledged: boolean } | null {
    const count = typeof validBelow === 'number' ? validBelow : Number(validBelow ?? 0);
    if (!Number.isFinite(count) || count <= 0) return null;
    const yes = acknowledged === true;
    return {
        count: String(count),
        acknowledged: yes,
        acknowledgment: yes
            ? `Acknowledged by ${initiator || 'the initiator'} when this ceremony was opened. The count is taken again when it is executed.`
            : 'Not acknowledged: executing this ceremony is refused while any remain.',
    };
}

/** Whether a key generation can be retired: only a key a re-key replaced, which is revocation-only. */
export function canRetire(row: Pick<CaKeyGenerationRow, 'state'>): boolean {
    return row.state === 'RevocationOnly';
}

/** What the Last CRL column says of a generation: the number and nextUpdate of a retired key's final CRL, else nothing. */
export function finalCrlSummary(row: Pick<CaKeyGenerationRow, 'state' | 'finalCrlNumber' | 'finalCrlNextUpdate'>): string | null {
    if (row.state !== 'Retired' || row.finalCrlNumber == null) return null;
    const day = localDay(row.finalCrlNextUpdate, '');
    return day ? `No. ${row.finalCrlNumber}, valid until ${day}` : `No. ${row.finalCrlNumber}`;
}

/** Whether the keys table needs its Last CRL column: only once a retired key has a last CRL to show. */
export function showsFinalCrlColumn(rows: ReadonlyArray<Pick<CaKeyGenerationRow, 'state' | 'finalCrlNumber' | 'finalCrlNextUpdate'>>): boolean {
    return rows.some((row) => finalCrlSummary(row) !== null);
}

/** How many certificates of each kind a retirement revokes, in words, for the confirm dialog. */
export function retirementCounts(plan: Pick<RetirementPlan, 'stillValid' | 'ownCertificates'>): string {
    const count = (kind: string) => plan.stillValid.filter((c) => c.kind === kind).length;
    const parts = [
        [count('Leaf'), 'end-entity certificate'],
        [count('Helper'), 'timestamp or CMP signer certificate'],
        [count('ChildCa'), 'subordinate CA certificate'],
        [count('Link'), 'link certificate'],
        [count('Cross'), 'cross-certificate'],
    ].filter(([n]) => (n as number) > 0).map(([n, what]) => `${n} ${what}${n === 1 ? '' : 's'}`);
    const issued = parts.length === 0 ? 'No certificate it issued is still valid.' : `It revokes ${parts.join(', ')} still valid.`;
    const own = plan.ownCertificates?.length ?? 0;
    return own === 0 ? issued : `${issued} This CA's own ${own === 1 ? 'certificate' : `${own} certificates`} over the key ${own === 1 ? 'is' : 'are'} revoked too.`;
}

/** The critical warning in the retirement dialog: what ends, irreversibly. */
export const RETIRE_KEY_WARNING =
    'Retiring is permanent. This key signs nothing ever again and its last CRL stays served. Certificates it issued that are still valid are revoked first and can no longer have their status changed.';

/** A warning or notice a re-key answers with. */
export interface RekeyAdvisory {
    reason: string;
    severity: string;
    title?: string | null;
    message: string;
}

type BadgeStatus = 'active' | 'revoked' | 'expired' | 'held' | 'pending' | 'locked' | 'disabled' | 'enabled';

/** The badge of a key generation's state: color says the state and nothing else. */
export function generationBadge(state: string): { status: BadgeStatus; label: string } {
    switch (state) {
        case 'Active': return { status: 'active', label: 'Active' };
        case 'Staged': return { status: 'pending', label: 'Staged' };
        case 'Pending': return { status: 'pending', label: 'Pending' };
        case 'RevocationOnly': return { status: 'held', label: 'Revocation only' };
        case 'Retired': return { status: 'disabled', label: 'Retired' };
        case 'Abandoned': return { status: 'disabled', label: 'Abandoned' };
        default: return { status: 'disabled', label: state || 'Unknown' };
    }
}

/** The badge of a link certificate: withdrawn, revoked, expired, or served. */
export function linkBadge(link: Pick<CaLinkRow, 'withdrawnAt' | 'revoked' | 'expired'>): { status: BadgeStatus; label: string } {
    if (link.withdrawnAt) return { status: 'disabled', label: 'Withdrawn' };
    if (link.revoked) return { status: 'revoked', label: 'Revoked' };
    if (link.expired) return { status: 'expired', label: 'Expired' };
    return { status: 'active', label: 'Served' };
}

/** What a link certificate is, in words. */
export function linkKindLabel(kind: string): string {
    if (kind === 'LinkNewWithOld') return 'NewWithOld: the new key, signed by the earlier key';
    if (kind === 'LinkOldWithNew') return 'OldWithNew: the earlier key, signed by the new key';
    return kind;
}

/** The file a link certificate downloads as. */
export function linkFileName(ca: { label?: string | null; name?: string | null }, link: Pick<CaLinkRow, 'kind' | 'serialNumber'>): string {
    const base = (ca.label || ca.name || 'ca').replace(/[^A-Za-z0-9._-]+/g, '-');
    const kind = link.kind === 'LinkNewWithOld' ? 'new-with-old' : link.kind === 'LinkOldWithNew' ? 'old-with-new' : 'link';
    return `${base}-${kind}-${link.serialNumber.slice(0, 16)}.pem`;
}

/** The generation of a re-key under way (pending or staged), if there is one. */
export function rekeyInFlight(rows: readonly CaKeyGenerationRow[]): CaKeyGenerationRow | null {
    return rows.find((r) => r.state === 'Pending' || r.state === 'Staged') ?? null;
}

/** Which re-key actions the panel offers for these generations. Reconcile is always offered. */
export function rekeyActions(rows: readonly CaKeyGenerationRow[]): { stage: boolean; activate: boolean; abort: boolean; reconcile: boolean } {
    const inFlight = rekeyInFlight(rows);
    return {
        stage: inFlight == null,
        activate: inFlight?.state === 'Staged',
        abort: inFlight != null,
        reconcile: true,
    };
}

/** Every link certificate of the CA, oldest generation first. */
export function allLinks(rows: readonly CaKeyGenerationRow[]): CaLinkRow[] {
    return rows.flatMap((r) => r.links ?? []);
}

export const LINK_YEARS_MIN = 1;
export const LINK_YEARS_MAX = 3;
export const REKEY_YEARS_MIN = 1;
export const REKEY_YEARS_MAX = 50;

/** What is wrong with a link validity, or null. */
export function linkYearsProblem(years: number | ''): string | null {
    if (years === '' || !Number.isInteger(years)) return 'Enter a whole number of years.';
    if (years < LINK_YEARS_MIN || years > LINK_YEARS_MAX) return `From ${LINK_YEARS_MIN} to ${LINK_YEARS_MAX} years.`;
    return null;
}

/** What is wrong with the validity of the certificate over the new key, or null. */
export function rekeyYearsProblem(years: number | ''): string | null {
    if (years === '' || !Number.isInteger(years)) return 'Enter a whole number of years.';
    if (years < REKEY_YEARS_MIN || years > REKEY_YEARS_MAX) return `From ${REKEY_YEARS_MIN} to ${REKEY_YEARS_MAX} years.`;
    return null;
}

/** The warnings a 409 answer to a re-key asks to be acknowledged, from the error's parsed body; empty for any other error. */
export function advisoriesToAcknowledge(err: unknown): RekeyAdvisory[] {
    const e = err as { status?: number; problem?: { raw?: unknown } } | null;
    if (e?.status !== 409) return [];
    const raw = e.problem?.raw as { requiresAcknowledgement?: unknown; advisories?: unknown } | undefined;
    if (raw?.requiresAcknowledgement !== true || !Array.isArray(raw.advisories)) return [];
    return raw.advisories.filter((a): a is RekeyAdvisory =>
        !!a && typeof (a as RekeyAdvisory).reason === 'string' && typeof (a as RekeyAdvisory).message === 'string');
}

/** The notice under the Keys panel of a root: what its links are for. */
export const ROOT_LINKS_NOTICE =
    'Link certificates let clients that trust only one of the root\'s keys accept what the other signed. Give the new root certificate to relying parties before activation, then withdraw the links once they have it.';

/** The warning beside a re-key of a root: what stays the administrator's work. */
export const ROOT_REKEY_WARNING =
    'Subordinate CAs keep chaining to the earlier root until each is re-certified by the new key. Restart the node after activation when this CA signs sign-in certificates.';

/** The notice beside Re-certify on an intermediate. */
export const RECERTIFY_NOTICE =
    'Re-certify after the parent CA was re-keyed: the parent\'s new key signs a certificate over this CA\'s unchanged key, ending when the current one ends. The current certificate stays valid.';

// ── Cross-certification ──────────────────────────────────────────────────────────────────

/** A cross-certificate a root takes part in, as `GET /api/v1/admin/authorities/{caId}/cross-certificates` lists it. */
export interface CaCrossCertificateRow {
    certificateId: string;
    serialNumber: string;
    /** Subject: the certificate is over this root's key; Issuer: this root's key signed it. */
    role: 'Subject' | 'Issuer';
    subjectCaId: string;
    subjectCaName: string | null;
    issuerCaId: string;
    issuerCaName: string | null;
    subjectKeyId: string;
    signerKeyId: string | null;
    notBefore: string;
    notAfter: string;
    revoked: boolean;
    withdrawnAt: string | null;
    expired: boolean;
    inChains: boolean;
    ceremonyId: string | null;
    pem: string;
}

/** Another root this root may be cross-certified by, as `GET .../cross-certify/candidates` lists it. */
export interface CrossCertifyCandidate {
    caId: string;
    name: string;
    spaceId: string | null;
    keyAlgorithm: string;
    postQuantum: boolean;
    notAfter: string;
}

/** The badge of a cross-certificate: withdrawn, revoked, expired, or served. */
export function crossBadge(row: Pick<CaCrossCertificateRow, 'withdrawnAt' | 'revoked' | 'expired'>): { status: BadgeStatus; label: string } {
    return linkBadge(row);
}

/** What a cross-certificate is, in words, from the root whose panel lists it. */
export function crossRoleLabel(row: Pick<CaCrossCertificateRow, 'role' | 'subjectCaName' | 'issuerCaName'>): string {
    return row.role === 'Subject'
        ? `This root's key, certified by ${row.issuerCaName ?? 'a root in another space'}`
        : `${row.subjectCaName ?? 'A root in another space'}'s key, certified by this root`;
}

/** Whether the panel offers the in-chains switch for a cross-certificate: only on the root it certifies, and not once withdrawn. */
export function canSetCrossInChains(row: Pick<CaCrossCertificateRow, 'role' | 'withdrawnAt'>): boolean {
    return row.role === 'Subject' && !row.withdrawnAt;
}

/** The file a cross-certificate downloads as. */
export function crossFileName(ca: { label?: string | null; name?: string | null }, row: Pick<CaCrossCertificateRow, 'role' | 'serialNumber'>): string {
    const base = (ca.label || ca.name || 'ca').replace(/[^A-Za-z0-9._-]+/g, '-');
    return `${base}-cross-${row.role === 'Subject' ? 'certified' : 'signed'}-${row.serialNumber.slice(0, 16)}.pem`;
}

export const CROSS_YEARS_MIN = 1;
export const CROSS_YEARS_MAX = 10;
export const CROSS_PATH_LENGTH_MAX = 16;

/** What is wrong with a cross-certificate's validity, or null. */
export function crossYearsProblem(years: number | ''): string | null {
    if (years === '' || !Number.isInteger(years)) return 'Enter a whole number of years.';
    if (years < CROSS_YEARS_MIN || years > CROSS_YEARS_MAX) return `From ${CROSS_YEARS_MIN} to ${CROSS_YEARS_MAX} years.`;
    return null;
}

/** What is wrong with a path length left blank for the default or given from 0 to 16, or null. */
export function crossPathLengthProblem(value: number | ''): string | null {
    if (value === '') return null;
    if (!Number.isInteger(value) || value < 0 || value > CROSS_PATH_LENGTH_MAX) return `A path length is from 0 to ${CROSS_PATH_LENGTH_MAX}, or blank for the depth of the root's hierarchy.`;
    return null;
}

/** The notice beside the cross-certificates of a root (20 to 40 words). */
export const CROSS_CERTIFICATES_NOTICE =
    'A cross-certificate lets clients that trust another root of this instance accept what this root issues. It is served in EST cacerts and by serial; enrollment chains carry it once turned on.';

/** The warning beside the cross-certification form (20 to 40 words). */
export const CROSS_CERTIFY_WARNING =
    'Cross-certification joins two roots: clients that trust the other root will accept everything this root and its CAs issue, within the path length. Withdraw it at once if either root is compromised.';

/** Under the cross-certificates of a root, for a manager of the CA who is not a system administrator. */
export const CROSS_NEEDS_SYSTEM_ADMIN =
    'Cross-certifying, withdrawing a cross-certificate and choosing whether chains carry it need a system administrator, since a cross-certification joins two roots and may join two spaces.';

/** The hint beside the in-chains switch. */
export const CROSS_IN_CHAINS_HINT =
    'One bridge is served per root: turning this on turns off the root\'s re-key link and its other cross-certificates in chains.';
