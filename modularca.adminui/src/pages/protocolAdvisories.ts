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

/** The advisories the server attached to one protocol configuration; empty when there are none. */
export function advisoriesOf(config: any): ProtocolAdvisory[] {
    return Array.isArray(config?.advisories) ? (config.advisories as ProtocolAdvisory[]) : [];
}

/**
 * The reason the server gives for MSAE on a post-quantum CA in a PQC Only scope: Windows clients
 * that enroll with RSA or ECDSA keys are refused, but a template that asks for a post-quantum key
 * still enrolls. An advisory, not a reason the protocol cannot run.
 */
export const PQC_ONLY_MSAE_ADVISORY = 'PqcOnlyMsaeClassicalKeys';

/** Whether an advisory stops the protocol on its CA; the PQC Only MSAE advisory does not. */
export const isBlockingAdvisory = (advisory: ProtocolAdvisory): boolean => advisory.reason !== PQC_ONLY_MSAE_ADVISORY;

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
                    found.push({ caId: ca.id, caName: ca.name || ca.label || ca.id, protocol: config.protocol, advisory });
                }
            }
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return found.sort((a, b) => a.caName.localeCompare(b.caName) || a.protocol.localeCompare(b.protocol));
}
