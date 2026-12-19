/*
 * The CA page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them, tab by
 * tab. Data only, so the web tests can plan each tab at any width without a browser. The summary,
 * what keeps the CA from working, the line to the Services tab and the tab strip are the layout's
 * header, so they move with the cards; each tab's sections are its cards.
 */
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';
import type { CaDetailTab } from './caDetailTabs';
import { HISTORY_COLUMN_LAYOUT } from './caRenewal';
import { DETAIL_ASKS, SECTION_FRAME_PX, fieldsHeight, tableCardAsk, tableHeight, type DetailCard } from './detailPageLayout';

/** The width settings of the Protocol Configurations table's columns, by column key. */
export const PROTOCOL_COLUMN_SIZES = {
    protocol: { defaultWidth: 200, minWidth: 120, grow: false },
    enabled: { defaultWidth: 120, grow: false },
    requestProfile: { defaultWidth: 200, minWidth: 120, grow: false },
    certProfile: { defaultWidth: 200, minWidth: 120, grow: false },
    profile: { defaultWidth: 200, minWidth: 120, grow: false },
} as const satisfies Record<string, TrackColumn>;

const widths = (list: number[]): TrackColumn[] => list.map((defaultWidth) => ({ defaultWidth }));

/**
 * The width, in px, each section of the CA page asks for.
 * - fields: Key and Certificate Lifetime, Certificate Details, Service URLs, OCSP Responder.
 * - issued: four counts of about 80 px with 40 px between them, the total line, and the frame,
 *   about 480 px; it heads the two tables of its tab and takes their width, so it asks just past
 *   a medium card, which puts it in their column (wide cards stacked in one column share one width).
 * - renewal: the certificate history table (HISTORY_COLUMN_LAYOUT).
 * - keys: the key generations table, eight columns at the 120 px default.
 * - protocols: the Protocol Configurations table.
 * - services: the service certificates table: certificate, serial, profile, expires, state, actions.
 * - bulk: the bulk reissue plans table: made, by, target, state, would reissue, reissued, view.
 * - notHeld: the revoked serials table: serial, reason, revoked, on the CRL, recorded by, note.
 */
export const CA_ASKS = {
    fields: DETAIL_ASKS.fields,
    issued: 780,
    renewal: tableCardAsk(Object.values(HISTORY_COLUMN_LAYOUT)),
    keys: tableAskWidth(widths([120, 120, 120, 120, 120, 120, 120, 120])) + SECTION_FRAME_PX,
    protocols: tableCardAsk(Object.values(PROTOCOL_COLUMN_SIZES)),
    services: tableAskWidth([...widths([200, 220, 280]), { defaultWidth: 180, dateTime: true }, ...widths([110, 120])]) + SECTION_FRAME_PX,
    bulk: tableAskWidth(widths([170, 130, 200, 110, 120, 100, 90])) + SECTION_FRAME_PX,
    notHeld: tableAskWidth([{ defaultWidth: 280 }, { defaultWidth: 180 }, { defaultWidth: 190, dateTime: true }, { defaultWidth: 195, dateTime: true }, { defaultWidth: 140 }, { defaultWidth: 165 }]) + SECTION_FRAME_PX,
} as const;

/** What decides which sections a CA's tabs show. */
export interface CaLayoutFacts {
    /** The CA has a lifetime to show (cryptoperiodRows). */
    lifetime: boolean;
    /** The CA has a certificate. */
    certificate: boolean;
    /** An SSH CA: no keys panel, service certificates or issued counts. */
    ssh: boolean;
    /** The OCSP responder's state is known. */
    ocsp: boolean;
    /** The CA has an id (a CA from the hierarchy feed always has). */
    id: boolean;
    /** The reader may view certificates on this CA. */
    certView: boolean;
    /** The reader may revoke on this CA. */
    certRevoke: boolean;
}

/** The ids of the cards each tab can show, in listed order. Every one is kept mounted (ParkedContent) whichever tab is open. */
export const CA_TAB_CARD_IDS: Readonly<Record<CaDetailTab, readonly string[]>> = {
    overview: ['lifetime', 'certificate', 'urls'],
    keys: ['renewal', 'keys'],
    services: ['protocols', 'ocsp', 'services'],
    issued: ['issued', 'bulk', 'notHeld'],
};

/**
 * The cards of one tab of the CA page.
 * - Overview: Key and Certificate Lifetime, Certificate Details and Service URLs, all medium.
 * - Keys & Renewal: the certificate history and the keys, both tables; none without a certificate
 *   (the header says so).
 * - Services: Protocol Configurations (a table), OCSP Responder (medium) and Service Certificates
 *   (a table).
 * - Issued Certificates: the counts, then bulk reissue and the certificates the CA does not hold
 *   (both tables), one column of one width.
 */
export function caTabCards(tab: CaDetailTab, f: CaLayoutFacts): DetailCard[] {
    const x509 = f.certificate && !f.ssh;
    switch (tab) {
        case 'overview': return [
            ...(f.lifetime ? [{ id: 'lifetime', ask: CA_ASKS.fields, height: fieldsHeight(4) + 40 }] : []),
            { id: 'certificate', ask: CA_ASKS.fields, height: fieldsHeight(11) },
            { id: 'urls', ask: CA_ASKS.fields, height: fieldsHeight(4) + 30 },
        ];
        case 'keys': return [
            ...(f.certificate ? [{ id: 'renewal', ask: CA_ASKS.renewal, height: tableHeight(2) + 120, table: true }] : []),
            ...(x509 ? [{ id: 'keys', ask: CA_ASKS.keys, height: tableHeight(1) + 160, table: true }] : []),
        ];
        case 'services': return [
            { id: 'protocols', ask: CA_ASKS.protocols, height: tableHeight(5), table: true },
            ...(f.ocsp ? [{ id: 'ocsp', ask: CA_ASKS.fields, height: fieldsHeight(2) }] : []),
            ...(x509 ? [{ id: 'services', ask: CA_ASKS.services, height: tableHeight(3) + 120, table: true }] : []),
        ];
        case 'issued': return [
            ...(x509 && f.id && f.certView ? [{ id: 'issued', ask: CA_ASKS.issued, height: 130 }] : []),
            ...(f.id ? [{ id: 'bulk', ask: CA_ASKS.bulk, height: 320, table: true }] : []),
            ...(f.certificate && f.id && f.certRevoke ? [{ id: 'notHeld', ask: CA_ASKS.notHeld, height: 360, table: true }] : []),
        ];
    }
}

/** Every tab's cards, for the block the page keeps on every tab (CardLayout's `blockSets`). */
export function caBlockSets(f: CaLayoutFacts): DetailCard[][] {
    return (Object.keys(CA_TAB_CARD_IDS) as CaDetailTab[]).map((tab) => caTabCards(tab, f));
}
