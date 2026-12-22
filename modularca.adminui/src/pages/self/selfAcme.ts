/*
 * What the self-service ACME page says about a CA, apart from its layout (selfServiceLayout.ts).
 */

/** One CA that serves ACME, as `GET /api/v1/user/acme` lists it. */
export interface AcmeCa {
    name: string;
    label: string;
    isDefault: boolean;
    directoryUrl: string;
    /** Whether an ACME client must register with an external account binding at this CA: the instance-wide setting or the CA's own. */
    eabRequired: boolean;
    /** Whether PQC Only applies to the CA, so that an order for an RSA or ECDSA key is refused. */
    pqcOnly?: boolean;
}

/** The amber warning over the client examples of a CA in PQC Only mode, as the management ACME page warns. */
export const SELF_ACME_PQC_ONLY_WARNING =
    'PQC Only applies to this CA: only a CSR for a post-quantum key is issued. certbot, acme.sh and win-acme make RSA or ECDSA keys by default, so their orders are refused.';

/** The warning to show over the client examples of `ca`, or null when its clients can be issued for. */
export function acmeClientWarning(ca: Pick<AcmeCa, 'pqcOnly'> | null): string | null {
    return ca?.pqcOnly === true ? SELF_ACME_PQC_ONLY_WARNING : null;
}
