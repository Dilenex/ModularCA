/** One reason a protocol configuration on a CA cannot work, as the API reports it. */
export interface ProtocolAdvisory {
    /** A stable code, e.g. `ScepRequiresRsaKey`. */
    reason: string;
    /** The sentence to show the operator. */
    message: string;
}

/** An enabled protocol configuration that cannot run on its CA. */
export interface ProtocolFinding {
    caId: string;
    caName: string;
    protocol: string;
    advisory: ProtocolAdvisory;
}

/** The notice for SCEP that accepts requests without a challenge password. */
export const SCEP_WITHOUT_CHALLENGE: ProtocolAdvisory = {
    reason: 'ScepWithoutChallenge',
    message: 'SCEP accepts requests without a challenge password: anyone who can reach this CA\'s SCEP endpoint '
        + 'can enroll. Turn on Require Challenge Password unless open enrollment is intended.',
};

/**
 * The notice on SCEP's card and on its defaults: the protocol has no post-quantum path. A SCEP
 * client encrypts its request to the CA certificate with RSA key transport, so the server
 * refuses SCEP on any CA whose key is not RSA (`ScepRequiresRsaKey`), a post-quantum one included.
 */
export const SCEP_CLASSICAL_ONLY = {
    title: 'SCEP is classical only',
    detail: 'SCEP works only with an RSA CA key and has no post-quantum path. Plan to move devices that enroll over SCEP to EST or CMP.',
} as const;

/** The classical-only notice for a protocol, or null: today SCEP alone has one. */
export function classicalOnlyNotice(protocol: string | null | undefined): { title: string; detail: string } | null {
    return (protocol || '').toUpperCase() === 'SCEP' ? SCEP_CLASSICAL_ONLY : null;
}

/**
 * The notice for a protocol configuration that can run but is open by its own setting, unlike the
 * server's advisories, which say it cannot run: today SCEP with the challenge password off. Keyed
 * on the setting alone, so the protocol page can show it as the toggle changes; `requireEnabled`
 * leaves out a disabled row, for the CA page. A feed without the setting gives no notice.
 */
export function openEnrollmentNotice(config: any, requireEnabled = false): ProtocolAdvisory | null {
    if ((config?.protocol || '').toUpperCase() !== 'SCEP') return null;
    if (requireEnabled && !config?.enabled) return null;
    return config?.scepChallengeRequired === false ? SCEP_WITHOUT_CHALLENGE : null;
}

/**
 * The notice for a protocol that issues under a profile the system keeps for its own
 * certificates: one found by name, one a CA issues its timestamp signer, OCSP responder or CMP
 * signer from, or one listing time stamping or OCSP signing. Such a row was saved before the
 * server refused it, or by a build before 0.4.6, which gave a new CA the first profile by name.
 * Keyed on the server's mark (`certProfileInfrastructure` on a row, `isInfrastructure` on a
 * profile), never on a name; OCSP issues nothing under a profile and gets no notice.
 */
export function systemProfileNotice(config: any): ProtocolAdvisory | null {
    const protocol = String(config?.protocol || '').toUpperCase();
    const name = config?.certProfileName;
    if (!protocol || protocol === 'OCSP' || typeof name !== 'string' || config?.certProfileInfrastructure !== true) return null;
    return {
        reason: 'ProtocolIssuesUnderSystemProfile',
        message: `${protocol} on this CA issues under "${name}", a profile the system keeps for its own certificates, `
            + 'chosen before such a choice was refused. Choose a profile for end-entity certificates, then save.',
    };
}

/** An enabled protocol configuration that issues under a system profile. */
export interface SystemProfileFinding {
    caId: string;
    caName: string;
    protocol: string;
    profileName: string;
}

/**
 * Every enabled protocol configuration that issues under a system profile
 * (systemProfileNotice), from the hierarchy feed, children included, ordered by CA name and
 * protocol. A disabled configuration is left out: it issues nothing.
 */
export function systemProfileFindings(hierarchy: any[]): SystemProfileFinding[] {
    const found: SystemProfileFinding[] = [];
    const walk = (cas: any[]) => {
        for (const ca of cas || []) {
            for (const config of ca?.protocolConfigs || []) {
                if (!config?.enabled || !systemProfileNotice(config)) continue;
                found.push({ caId: ca.id, caName: ca.name || ca.label || ca.id, protocol: String(config.protocol).toUpperCase(), profileName: config.certProfileName });
            }
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return found.sort((a, b) => a.caName.localeCompare(b.caName) || a.protocol.localeCompare(b.protocol));
}

/**
 * The one severity of a protocol that is switched on but cannot run on its CA, read by every page
 * that says so: System Health and the Dashboard's Needs attention (`tone`), the notices on the CA
 * page and in the protocol drawer (`severity`), and the Protocol Configuration, ACME and CA
 * Services tables (`badge`, `textClass`). A warning, amber: the CA and every other protocol keep
 * working, and the readiness check does not count it.
 */
export const PROTOCOL_CANNOT_RUN = {
    tone: 'warn',
    severity: 'warning',
    badge: 'held',
    textClass: 'text-warn',
} as const;

/**
 * The one severity of a protocol that runs but is set up so that some clients or requests are
 * not served as intended: one issuing under a system profile, CMP with no CMP signer on a CA
 * whose certificate cannot sign its responses, and a certificate profile its request profile
 * does not allow. A warning, amber, on System Health and the Dashboard's Needs attention.
 */
export const PROTOCOL_MISCONFIGURED = { tone: 'warn', severity: 'warning' } as const;

/** An enabled CMP configuration on a CA with no CMP signing certificate. */
export interface CmpSignerFinding {
    caId: string;
    caName: string;
}

/**
 * Every enabled CMP configuration on an enabled CA with no CMP signing certificate whose own
 * certificate does not carry digitalSignature (or cannot be read): signature-protected responses
 * are then signed with a certificate OpenSSL-based clients reject. The server says the same at
 * start ("[CMP WARNING]"); the CMP settings call it a warning on the same terms
 * (`cmpSignerNotice`). From the hierarchy feed, children included, ordered by CA name.
 */
export function cmpSignerFindings(hierarchy: any[]): CmpSignerFinding[] {
    const found: CmpSignerFinding[] = [];
    const walk = (cas: any[]) => {
        for (const ca of cas || []) {
            const cmpOn = (ca?.protocolConfigs || []).some((c: any) => c?.enabled && String(c?.protocol || '').toUpperCase() === 'CMP');
            if (cmpOn && ca?.isEnabled !== false && !ca?.cmpSigningCertificateId && ca?.certificate?.carriesDigitalSignature !== true)
                found.push({ caId: ca.id, caName: ca.name || ca.label || ca.id });
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return found.sort((a, b) => a.caName.localeCompare(b.caName));
}

/** An enabled protocol whose request profile does not allow its certificate profile. */
export interface ProfileNotAllowedFinding {
    caId: string;
    caName: string;
    protocol: string;
    /** The server's sentence (MCA-CFG-022), naming the profiles it allows. */
    message: string;
    /** The stored row, for the notice's words: its profile names and `allowedCertProfileNames`. */
    config: any;
}

/**
 * The reason the server gives for a protocol whose request profile does not allow its certificate
 * profile: every enrollment is refused. Where the row also carries `certProfileNotAllowed` (the
 * reader can fix it), profileNotAllowedFindings words it, and protocolFindings leaves it out.
 */
export const CERT_PROFILE_NOT_ALLOWED_ADVISORY = 'CertProfileNotAllowedByRequestProfile';

/**
 * Every enabled protocol configuration whose request profile does not allow its certificate
 * profile (`certProfileNotAllowed` in the hierarchy feed), so every enrollment is refused.
 * Children included, ordered by CA name and protocol.
 */
export function profileNotAllowedFindings(hierarchy: any[]): ProfileNotAllowedFinding[] {
    const found: ProfileNotAllowedFinding[] = [];
    const walk = (cas: any[]) => {
        for (const ca of cas || []) {
            for (const config of ca?.protocolConfigs || []) {
                if (!config?.enabled || typeof config?.certProfileNotAllowed !== 'string' || !config.certProfileNotAllowed) continue;
                found.push({ caId: ca.id, caName: ca.name || ca.label || ca.id, protocol: String(config.protocol).toUpperCase(), message: config.certProfileNotAllowed, config });
            }
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return found.sort((a, b) => a.caName.localeCompare(b.caName) || a.protocol.localeCompare(b.protocol));
}

/**
 * The catalog code (MCA-...) of the refusal a request meets for each advisory reason that has
 * one. The other reasons are internal identifiers, so a notice shows no code for them.
 */
const ADVISORY_CATALOG_CODES: Record<string, string> = {
    CaDisabled: 'MCA-CFG-015',
    CaCertificateRevoked: 'MCA-CFG-004',
    CaCertificateOutsideValidity: 'MCA-CFG-014',
    PqcOnlyCaStopped: 'MCA-POL-003',
    PqcOnlyScepUnavailable: 'MCA-POL-004',
    ProtocolIssuesUnderSystemProfile: 'MCA-CFG-025',
    [CERT_PROFILE_NOT_ALLOWED_ADVISORY]: 'MCA-CFG-022',
};

/** The code a notice shows for an advisory: its catalog code, a reason already in that form, or none. */
export function advisoryCode(reason: string | null | undefined): string | undefined {
    if (!reason) return undefined;
    if (/^MCA-[A-Z]{3}-\d{3}$/.test(reason)) return reason;
    return ADVISORY_CATALOG_CODES[reason];
}

/** The advisories the server attached to one protocol configuration; empty when there are none. */
export function advisoriesOf(config: any): ProtocolAdvisory[] {
    return Array.isArray(config?.advisories) ? (config.advisories as ProtocolAdvisory[]) : [];
}

/**
 * The sentences a protocol configuration save answered in `advisories`: each a reason and a
 * message, as the list's are; a plain sentence, as a server before 0.5.0 sent, is kept too.
 */
export function savedAdvisoryNotes(saved: any): string[] {
    if (!Array.isArray(saved?.advisories)) return [];
    return saved.advisories
        .map((a: unknown) => typeof a === 'string' ? a : typeof (a as ProtocolAdvisory | null)?.message === 'string' ? (a as ProtocolAdvisory).message : null)
        .filter((m: string | null): m is string => !!m);
}

/**
 * The reason the server gives for MSAE on a post-quantum CA in a PQC Only scope: Windows clients
 * that enroll with RSA or ECDSA keys are refused, but a template that asks for a post-quantum key
 * still enrolls. An advisory, not a reason the protocol cannot run.
 */
export const PQC_ONLY_MSAE_ADVISORY = 'PqcOnlyMsaeClassicalKeys';

/** The reason the server gives for a protocol on a CA that is not issuing: disabled, or beneath a disabled CA. */
export const CA_NOT_ISSUING_ADVISORY = 'CaDisabled';

/**
 * The heading of a blocking advisory. A CA that is not issuing still answers revocation and status
 * requests through the protocol, so it is not said to refuse every client. With a CA name the
 * heading names the CA (System Health, the Dashboard); without, it is read on that CA's own page.
 */
export function protocolAdvisoryTitle(protocol: string, advisory: ProtocolAdvisory, caName?: string): string {
    const notIssuing = advisory.reason === CA_NOT_ISSUING_ADVISORY;
    if (caName) return notIssuing ? `${protocol} on ${caName} is not issuing` : `${protocol} on ${caName} refuses every client`;
    return notIssuing ? `${protocol} is not issuing on this CA` : `${protocol} cannot run on this CA`;
}

/** Whether an advisory stops the protocol on its CA; the PQC Only MSAE advisory does not. */
export const isBlockingAdvisory = (advisory: ProtocolAdvisory): boolean => advisory.reason !== PQC_ONLY_MSAE_ADVISORY;

/**
 * The words of the badge of an enabled protocol that advisories hold: "Not issuing" when all that
 * holds it is a CA that is not issuing, since it still answers there; "Cannot run" otherwise.
 */
export function heldWords(advisories: ReadonlyArray<{ reason: string }> | null | undefined): 'Not issuing' | 'Cannot run' {
    const blocking = (advisories ?? []).filter((a) => a.reason !== PQC_ONLY_MSAE_ADVISORY);
    return blocking.length > 0 && blocking.every((a) => a.reason === CA_NOT_ISSUING_ADVISORY) ? 'Not issuing' : 'Cannot run';
}

/** The reason the server gives for an OCSP responder that cannot sign; the OCSP Responders card reports it. */
export const OCSP_RESPONDER_UNUSABLE = 'OcspResponderUnusable';

/**
 * Every enabled protocol configuration that cannot run on its CA, from the hierarchy feed,
 * children included, ordered by CA name and protocol. A disabled configuration is left out: it
 * refuses nothing. An OCSP responder that cannot sign is left to the OCSP Responders card,
 * which says the same from the same check.
 */
export function protocolFindings(hierarchy: any[]): ProtocolFinding[] {
    const found: ProtocolFinding[] = [];
    const walk = (cas: any[]) => {
        for (const ca of cas || []) {
            for (const config of ca?.protocolConfigs || []) {
                if (!config?.enabled) continue;
                for (const advisory of advisoriesOf(config)) {
                    if (advisory.reason === OCSP_RESPONDER_UNUSABLE || !isBlockingAdvisory(advisory)) continue;
                    // Worded with its profile names by profileNotAllowedFindings where the row names them.
                    if (advisory.reason === CERT_PROFILE_NOT_ALLOWED_ADVISORY && config.certProfileNotAllowed) continue;
                    found.push({ caId: ca.id, caName: ca.name || ca.label || ca.id, protocol: config.protocol, advisory });
                }
            }
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return found.sort((a, b) => a.caName.localeCompare(b.caName) || a.protocol.localeCompare(b.protocol));
}
