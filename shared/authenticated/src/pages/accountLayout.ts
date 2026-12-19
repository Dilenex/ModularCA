/*
 * My Account's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them, on each
 * tab. Data only, so the web tests can plan the page at any width without a browser.
 */
import type { CardSpec } from '@shared/cardLayout';
import type { AccountTab } from './accountTab';

/**
 * The width, in px, every tab's card asks for: the account's details two across (a username and a
 * display name), a security key's row with its name field and Register Key, and a badge with its
 * scope. The three tabs ask the same, so the heading and tabs stay put when the tab changes.
 */
export const ACCOUNT_CARD_ASK = 600;

/** The tab's one card: Account Details, the security methods, or the badges. */
export function accountCards(tab: AccountTab): CardSpec[] {
    return [{ id: tab, ask: ACCOUNT_CARD_ASK }];
}
