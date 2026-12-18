/*
 * What the Dashboard's "Needs attention" takes from System Health, and the words it uses when
 * the list is empty. No React here, so tests/modularca.web.tests covers it.
 */
import type { AttentionItem, AttentionTone } from './systemHealthModel';

/** What the Dashboard already lists from its own reads. */
export interface DashboardShown {
    /** The signer journal's entry is shown. */
    journal: boolean;
    /** Each CA's own entry: its page (`/authorities/manage/<id>`) and its words ("Root: Certificate expiring"). */
    cas: readonly { to: string; title: string }[];
}

/**
 * System Health's lines that the Dashboard adds to its own, so no certificate is listed twice:
 * the certificate counts are left out (the Dashboard lists each of those certificates, in its
 * scope) but not that they did not load; the journal when its entry is shown; a CA key notice when
 * the CA's own entry says the same, so a second notice of that CA stays; and the keystore counts of
 * CA certificates when the CA entries can account for them. Order is kept.
 */
export function dashboardHealthItems(items: readonly AttentionItem[], shown: DashboardShown): AttentionItem[] {
    return items.filter((item) => {
        if (item.card === 'certificates') return item.tone === 'unknown';
        if (item.key === 'journal') return !shown.journal;
        if (item.key.startsWith('ca-key-')) return !shown.cas.some((ca) => ca.to === item.to && ca.title === item.text);
        if (item.key === 'keystore-expired' || item.key === 'keystore-expiring') return shown.cas.length < (item.count ?? 1);
        return true;
    });
}

/** The dot of a line, by tone: red, amber, gray for not known, cyan for a notice. */
export const ATTENTION_DOT: Record<AttentionTone, string> = { crit: 'bg-crit', warn: 'bg-warn', unknown: 'bg-ink-faint', notice: 'bg-info' };

/** The text of a line, by tone. */
export const ATTENTION_TEXT: Record<AttentionTone, string> = { crit: 'text-crit', warn: 'text-warn', unknown: 'text-ink', notice: 'text-info' };

/**
 * What an empty "Needs attention" says, claiming only what was checked: certificates for every
 * viewer, and System Health too for one who may open it, once all of its reads have answered.
 * `elsewhere`: System Health lists something the Dashboard leaves out, such as an expired
 * certificate outside the chosen scope.
 */
export function emptyAttention(system: 'unchecked' | 'clear' | 'elsewhere'): { title: string; detail: string } {
    const certificates = 'No certificate expired in the last 30 days or is in its expiry warning without a replacement.';
    if (system === 'clear') return { title: 'Nothing needs attention', detail: `${certificates} System Health finds nothing to act on.` };
    return system === 'elsewhere'
        ? { title: 'No certificate needs attention in this scope', detail: `${certificates} System Health lists something outside it.` }
        : { title: 'No certificate needs attention', detail: certificates };
}
