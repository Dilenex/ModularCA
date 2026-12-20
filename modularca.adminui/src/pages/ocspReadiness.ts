/** How one CA answers OCSP, as the CA hierarchy feed reports it (`ocspResponder` on each CA). */
export interface CaOcspRow {
    id: string;
    name: string;
    /** `delegated`: a responder certificate signs. `direct`: the CA key signs. `none`: nothing can. */
    mode: string;
    /** Why every OCSP request for this CA is refused; null when it is answered. */
    problem: string | null;
    /** False for a disabled CA, which still answers OCSP but cannot have its responder reissued. */
    caEnabled: boolean;
}

/**
 * The CAs that are expected to answer OCSP, from the hierarchy feed, children included, disabled
 * ones too: a disabled CA still answers OCSP while its OCSP is on. A CA the feed reports nothing
 * for (no certificate) or as `off` (OCSP not served) is left out. Refusing CAs come first.
 */
export function ocspRows(hierarchy: any[]): CaOcspRow[] {
    const rows: CaOcspRow[] = [];
    const walk = (cas: any[]) => {
        for (const ca of cas || []) {
            const state = ca?.ocspResponder;
            if (state && state.mode !== 'off') {
                rows.push({ id: ca.id, name: ca.name || ca.label || ca.id, mode: state.mode, problem: state.problem ?? null, caEnabled: ca.isEnabled !== false });
            }
            walk(ca?.children);
        }
    };
    walk(hierarchy);
    return rows.sort((a, b) => Number(!!b.problem) - Number(!!a.problem) || a.name.localeCompare(b.name));
}

/**
 * The badge for one CA's `ocspResponder` state, the same on every page that shows it. Null when
 * the feed reports nothing for the CA.
 */
export function ocspStatus(state: { mode?: string; problem?: string | null } | null | undefined):
    { status: 'active' | 'revoked' | 'held' | 'disabled'; label: string } | null {
    if (!state) return null;
    if (state.problem) return { status: 'revoked', label: 'Refusing' };
    if (state.mode === 'off') return { status: 'disabled', label: 'Not served' };
    if (state.mode === 'direct') return { status: 'held', label: 'CA key signs' };
    return { status: 'active', label: 'Answering' };
}

/**
 * Why a CA reported as `off` is not served (OcspResponderReadiness): OCSP is switched off for the
 * instance or for the CA, or the CA certificate is revoked or expired.
 */
export const OCSP_NOT_SERVED_REASON =
    'OCSP is switched off for this CA or for the instance, or the CA certificate is revoked or expired.';

/** Why the system signing CA is not served: setup switches every protocol off for it (SeedSystemCaProtocolConfigs). */
export const OCSP_NOT_SERVED_SYSTEM_CA =
    'The system signing CA signs the keystore files and issues no certificates, so no protocol is served for it, OCSP included.';

/** How a CA in `direct` mode answers. */
export const OCSP_DIRECT_SIGNING =
    "The CA's own key. No responder certificate is set, and the security policy allows it.";

/**
 * The hover text for a CA's OCSP badge in a list: why every request is refused, why OCSP is not
 * served, or that the CA key signs. Null for a CA that answers through its responder, or that the
 * feed reports nothing for.
 */
export function ocspBadgeTitle(ca: { label?: string | null; ocspResponder?: { mode?: string; problem?: string | null } | null }): string | null {
    const state = ca.ocspResponder;
    if (!state) return null;
    if (state.problem) return state.problem;
    if (state.mode === 'off')
        return (ca.label ?? '').toLowerCase() === 'system-signing-ca' ? OCSP_NOT_SERVED_SYSTEM_CA : OCSP_NOT_SERVED_REASON;
    if (state.mode === 'direct') return `Signed by: ${OCSP_DIRECT_SIGNING}`;
    return null;
}

/** The sentence under a refusing CA: what it means for clients, and what to do. */
export const OCSP_REFUSED_CONSEQUENCE =
    'Every OCSP request for a certificate this CA issued is answered "unauthorized". Reissue the OCSP responder on the Services tab of the CA\'s page.';

/** The same for a disabled CA, whose responder certificate cannot be reissued until it is enabled. */
export const OCSP_REFUSED_CONSEQUENCE_DISABLED =
    'Every OCSP request for a certificate this CA issued is answered "unauthorized". The responder certificate cannot be reissued while the CA is disabled: enable the CA, reissue the responder, then disable the CA again.';

/** The System Health line for a CA whose OCSP refuses every request. */
export function ocspRefusingText(row: Pick<CaOcspRow, 'name' | 'caEnabled'>): string {
    return row.caEnabled
        ? `OCSP for ${row.name} refuses every request`
        : `OCSP for ${row.name} refuses every request. Its responder certificate cannot be reissued while the CA is disabled: enable the CA, reissue the responder, then disable the CA again`;
}
