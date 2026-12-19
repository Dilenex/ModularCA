/*
 * The Notifications page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them, on each tab. Data only, so the web tests can plan the page at any width without a browser.
 */
import { tablePageCards, type CardSpec } from '@shared/cardLayout';

/**
 * The width, in px, each form card asks for: two fields across, each about 280 px for its label,
 * its field and the hint under it, the gap and padding. The read-only cards a system operator sees
 * list the same settings and ask the same.
 */
export const NOTIFICATION_FORM_ASK = 600;

/** The id of the Events tab's table card. */
export const NOTIFICATION_EVENTS_CARD_ID = 'events';

/** The Events tab: one table card, as a list page whose content is one table (what TablePage lays out). */
export function notificationEventsCards(tableAsk: number): CardSpec[] {
    return tablePageCards(tableAsk, NOTIFICATION_EVENTS_CARD_ID);
}

/**
 * The Delivery tab: Email and Webhooks, two medium cards. A system operator sees the same two,
 * read-only; nothing until a system administrator's configuration has loaded.
 */
export function notificationDeliveryCards(facts: { admin: boolean; loaded: boolean }): CardSpec[] {
    if (facts.admin && !facts.loaded) return [];
    const kind = facts.admin ? '' : '-read';
    return [
        { id: `email${kind}`, ask: NOTIFICATION_FORM_ASK },
        { id: `webhooks${kind}`, ask: NOTIFICATION_FORM_ASK },
    ];
}

/** The Security alerts tab: its settings form, one medium card; nothing until the configuration has loaded. */
export function notificationAlertCards(facts: { loaded: boolean }): CardSpec[] {
    return facts.loaded ? [{ id: 'alerts', ask: NOTIFICATION_FORM_ASK }] : [];
}

/** Every tab's cards as declared once loaded, for the one block the page keeps on every tab; Security alerts for a system administrator only. */
export function notificationBlockSets(facts: { tableAsk: number; admin: boolean }): CardSpec[][] {
    return [
        notificationEventsCards(facts.tableAsk),
        notificationDeliveryCards({ admin: facts.admin, loaded: true }),
        ...(facts.admin ? [notificationAlertCards({ loaded: true })] : []),
    ];
}
