/**
 * The Certificates page's bulk selection, kept out of React so the scope rule can be tested.
 *
 * Bug hunt 2026-11: the selection was cleared when the URL filters or the CA filter changed, but a
 * space scope reaches the list through the scope context, not the URL. Switching spaces reloaded
 * the list and kept the selection, so bulk revoke could act on certificates from the space the
 * operator had left.
 */

/**
 * A value that changes whenever the set of certificates the page can list changes: the filters,
 * the CA filter, or the console's CA or space scope. The page clears its selection when it does.
 *
 * @param view The current filters as a saved view writes them (no page number).
 * @param caIdFilter The issuing-CA filter, or ''.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 * @param scopeSpaceId The space the console scope is confined to, or null.
 */
export function selectionScopeKey(view: string, caIdFilter: string, scopeCaId: string | null, scopeSpaceId: string | null): string {
    return JSON.stringify([view, caIdFilter, scopeCaId ?? '', scopeSpaceId ?? '']);
}

/**
 * The serials bulk revoke may submit: the selected ones that were listed under the current scope
 * and filters. Anything else in the selection is dropped rather than sent, so a selection that
 * outlived a scope change can never revoke a certificate the page does not show.
 *
 * @param selected The selected keys (serials).
 * @param listed Every row loaded under the current scope and filters, by key; cleared with the selection.
 */
export function revocableSerials(selected: Iterable<string>, listed: ReadonlyMap<string, unknown>): string[] {
    return Array.from(selected).filter((key) => listed.has(key));
}

/** One toast after a bulk revoke: its kind and its words. */
export interface BulkRevokeToast {
    kind: 'success' | 'warning' | 'error' | 'info';
    text: string;
}

const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;

/**
 * The toasts for the answer of `POST /api/v1/admin/certificates/bulk-revoke`. When the signer's
 * journal refused a revocation (`journalRefusal`), the batch stopped there: the server's sentence
 * is shown once, with how many were not revoked, instead of a bare failure count; failures for
 * other reasons are counted apart.
 */
export function bulkRevokeToasts(res: unknown): BulkRevokeToast[] {
    const answer = (res && typeof res === 'object' ? res : {}) as {
        revoked?: unknown; skipped?: unknown; failed?: unknown; results?: unknown; journalRefusal?: unknown;
    };
    const num = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0);
    const revoked = num(answer.revoked), skipped = num(answer.skipped), failed = num(answer.failed);
    const refusal = typeof answer.journalRefusal === 'string' && answer.journalRefusal.trim() !== '' ? answer.journalRefusal.trim() : null;
    const notJournaled = refusal && Array.isArray(answer.results)
        ? answer.results.filter((r) => r && typeof r === 'object' && (r as { status?: unknown }).status === 'journal_refused').length
        : 0;

    const toasts: BulkRevokeToast[] = [];
    if (revoked > 0) toasts.push({ kind: 'success', text: `Revoked ${plural(revoked, 'certificate')}` });
    if (skipped > 0) toasts.push({ kind: 'warning', text: `${skipped} skipped (already revoked, CA cert, or not permitted)` });
    if (refusal) {
        const count = Math.max(notJournaled, 1);
        toasts.push({ kind: 'error', text: `${plural(count, 'certificate')} not revoked. ${refusal}` });
    }
    const otherFailures = failed - (refusal ? Math.max(notJournaled, 1) : 0);
    if (otherFailures > 0) toasts.push({ kind: 'error', text: `${otherFailures} failed to revoke` });
    if (toasts.length === 0) toasts.push({ kind: 'info', text: 'No certificates revoked' });
    return toasts;
}
