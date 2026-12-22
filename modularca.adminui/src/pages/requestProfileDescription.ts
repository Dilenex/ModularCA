/**
 * A request profile's description as the request forms show it: without its sentences about
 * approval. The form states whether a request made there needs an approver, computed by the
 * server for a request by hand; a stored sentence about approval can say otherwise, as the
 * built-in descriptions of an install upgraded from before 0.5.0 do ("Auto-approved via ACME
 * challenges"), and nothing on a row an administrator may have edited is rewritten. The profile's
 * own page shows the description in full. Null when nothing is left.
 */
export function requestFormDescription(description: string | null | undefined): string | null {
    if (!description) return null;
    const kept = description
        .split(/(?<=[.!?])\s+/)
        .filter((sentence) => !/approv/i.test(sentence))
        .join(' ')
        .trim();
    return kept.length > 0 ? kept : null;
}
