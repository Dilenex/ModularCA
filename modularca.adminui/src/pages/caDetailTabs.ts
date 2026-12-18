/**
 * The tabs of a CA's page, kept in the address as `?tab=` so a link can open one. No JSX, so the
 * web tests cover it.
 */

export type CaDetailTab = 'overview' | 'keys' | 'services' | 'issued';

/** The tabs in the order the strip shows them. */
export const CA_DETAIL_TABS: ReadonlyArray<{ key: CaDetailTab; label: string }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'keys', label: 'Keys & Renewal' },
    { key: 'services', label: 'Services' },
    { key: 'issued', label: 'Issued Certificates' },
];

/** The tab an address asks for; Overview for none or one the page does not have. */
export function caDetailTab(param: string | null | undefined): CaDetailTab {
    return CA_DETAIL_TABS.find((t) => t.key === param)?.key ?? 'overview';
}

/** The address of a CA's page, opened on `tab` (Overview needs no parameter). */
export function caDetailHref(caId: string, tab: CaDetailTab = 'overview'): string {
    const base = `/authorities/manage/${encodeURIComponent(caId)}`;
    return tab === 'overview' ? base : `${base}?tab=${tab}`;
}

/** What a CA's service certificate is to it, as the certificate read carries it (`caServiceUse`). */
export interface CaServiceUse {
    caId: string;
    caName: string;
    role: string;
    currentKey: boolean;
    generation?: number | null;
}

/** The name of a service certificate's role as the CA page labels its row. */
export function caServiceRoleLabel(role: string): string {
    switch (role) {
        case 'ocspResponder': return 'OCSP responder';
        case 'tsa': return 'TSA signer';
        case 'cmpSigner': return 'CMP signer';
        default: return role;
    }
}

/**
 * Where a certificate's page sends the reader in place of Reissue, when a CA names the
 * certificate as a service certificate: the Services tab of the CA's page for its current key,
 * Keys & Renewal for another key. The server refuses the ordinary reissue of either.
 */
export function caServiceReissueLink(use: CaServiceUse): { to: string; label: string; title: string } {
    const role = caServiceRoleLabel(use.role);
    return use.currentKey
        ? {
            to: caDetailHref(use.caId, 'services'),
            label: 'Reissue on the CA page',
            title: `The ${role} of ${use.caName} is reissued on its page, which points the CA at the new certificate`,
        }
        : {
            to: caDetailHref(use.caId, 'keys'),
            label: 'See the CA page',
            title: `The ${role} of a key ${use.caName} still uses is not reissued on its own`,
        };
}
