/*
 * The Profiles page's tables as the Synergy layout (shared/common/src/cardLayout.ts) sees them:
 * one table card on each of its six tabs. Data only, so the web tests can plan the page without a
 * browser. ProfileManagement.tsx and RequestProfiles.tsx spread these widths into their columns,
 * so a tab's ask cannot drift from its table.
 */
import { tablePageCards, type CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

type Sizes = Record<string, TrackColumn>;

/** Certificate profiles; CT is shown only while some profile submits to CT logs. */
export const CERT_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 240, minWidth: 160 }, type: { defaultWidth: 100 }, usages: { defaultWidth: 360, minWidth: 200 },
    keys: { defaultWidth: 240, minWidth: 140 }, ct: { defaultWidth: 80 }, validity: { defaultWidth: 160 },
} as const satisfies Sizes;
/** Signing profiles; Max Path is shown only while some profile sets one. */
export const SIGNING_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 220, minWidth: 150 }, issuer: { defaultWidth: 180 }, algorithms: { defaultWidth: 200 }, maxPath: { defaultWidth: 90 },
} as const satisfies Sizes;
/** Request profiles. */
export const REQUEST_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 240 }, approval: { defaultWidth: 110 }, dnRules: { defaultWidth: 100 }, san: { defaultWidth: 110 }, certProfile: { defaultWidth: 200 },
} as const satisfies Sizes;
/** SSH signing profiles. */
export const SSH_SIGNING_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 220, minWidth: 150 }, allows: { defaultWidth: 130 }, caKey: { defaultWidth: 170 }, validity: { defaultWidth: 120 },
} as const satisfies Sizes;
/** SSH certificate profiles. */
export const SSH_CERT_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 240, minWidth: 160 }, certificateType: { defaultWidth: 100 }, maxPrincipals: { defaultWidth: 150 }, validity: { defaultWidth: 120 },
} as const satisfies Sizes;
/** SSH request profiles. */
export const SSH_REQUEST_PROFILE_COLUMN_SIZES = {
    name: { defaultWidth: 220, minWidth: 150 }, certificateType: { defaultWidth: 100 }, approval: { defaultWidth: 110 }, caScope: { defaultWidth: 170 }, validity: { defaultWidth: 120 },
} as const satisfies Sizes;

/**
 * The six tabs' table cards, every column counted (CT and Max Path too, which come and go with
 * the rows), rows open and can be ticked: the one block the page keeps on every tab.
 */
export function profilesBlockSets(): CardSpec[][] {
    return [CERT_PROFILE_COLUMN_SIZES, SIGNING_PROFILE_COLUMN_SIZES, REQUEST_PROFILE_COLUMN_SIZES, SSH_SIGNING_PROFILE_COLUMN_SIZES, SSH_CERT_PROFILE_COLUMN_SIZES, SSH_REQUEST_PROFILE_COLUMN_SIZES]
        .map((sizes) => tablePageCards(tableAskWidth(Object.values(sizes), { open: true, tick: true })));
}
