/**
 * The tabs of a CA's page, kept in the address as `?tab=` so a link can open one. No JSX, so the
 * web tests cover it.
 */

import { PROTOCOL_CANNOT_RUN, heldWords } from './protocolAdvisories';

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

/**
 * The one line above a CA page's tabs that points at what needs attention on the Services tab,
 * where the full notices are: "1 thing needs attention under Services". Null for none.
 */
export function servicesAttentionText(count: number): string | null {
    if (count <= 0) return null;
    return `${count} ${count === 1 ? 'thing needs' : 'things need'} attention under Services`;
}

/**
 * A protocol's one state in the CA page's protocol table: Disabled, Enabled, or, where advisories
 * hold an enabled protocol, Cannot run or Not issuing, in the one badge every page gives that state.
 */
export function protocolStateOf(enabled: boolean, advisories: ReadonlyArray<{ reason: string }>): { status: 'enabled' | 'disabled' | typeof PROTOCOL_CANNOT_RUN.badge; label: string } {
    if (!enabled) return { status: 'disabled', label: 'Disabled' };
    return advisories.length > 0 ? { status: PROTOCOL_CANNOT_RUN.badge, label: heldWords(advisories) } : { status: 'enabled', label: 'Enabled' };
}

/**
 * A thumbprint as openssl and the public CA page print it, byte pairs in capitals separated by
 * colons ("AB:CD:EF"); a value that is not whole hex bytes is returned as it is.
 */
export function colonThumbprint(value: string): string {
    const hex = value.replace(/[\s:]/g, '');
    return /^(?:[0-9A-Fa-f]{2})+$/.test(hex) ? hex.toUpperCase().match(/.{2}/g)!.join(':') : value;
}

/**
 * The protocols a CA serves, for the Authorities list's side panel: the enabled ones by name,
 * "(cannot run)" or "(not issuing)" after one the server holds; "None enabled" when it serves none.
 */
export function servedProtocolsText(configs: ReadonlyArray<{ protocol?: string; enabled?: boolean }> | null | undefined, advisories: (config: any) => ReadonlyArray<{ reason: string }>): string {
    const served = (configs ?? []).filter((pc) => pc.enabled && pc.protocol);
    if (served.length === 0) return 'None enabled';
    return served.map((pc) => (advisories(pc).length > 0 ? `${pc.protocol} (${heldWords(advisories(pc)).toLowerCase()})` : pc.protocol)).join(', ');
}
