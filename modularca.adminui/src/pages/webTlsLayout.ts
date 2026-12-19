/*
 * The Web TLS Certificate page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them. Data only, so the web tests can plan the page at any width without a browser.
 *
 * The current certificate is a wide card; the reissue card is medium, beside it in a column of its
 * own where a third of the page holds it (from a 1,296 px page), and under it on a narrower page.
 * The reissue card opens into its form, several times its height; alone in its column it pushes
 * no other card.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The width, in px, each card asks for.
 * - current: the certificate's fields in two columns of about 330 (the serial and the SHA-256
 *   fingerprint break between pairs), with the card's and the panel's padding.
 * - reissue: the form with its fields stacked, a label and an input of about 340; its fields go
 *   two and three across as the card widens.
 */
export const WEB_TLS_ASKS = { current: 800, reissue: 400 } as const;

/** The page's cards: the current certificate, then the reissue card. */
export function webTlsCards(): CardSpec[] {
    return [
        { id: 'current', ask: WEB_TLS_ASKS.current },
        { id: 'reissue', ask: WEB_TLS_ASKS.reissue },
    ];
}
