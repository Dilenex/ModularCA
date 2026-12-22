/**
 * The names a certificate request will be issued under, as the request list sends them: what it
 * asked for, the names issuing it gives (overrides applied, read by the server with the rule
 * issuance uses), and for a request that replaces a certificate that certificate's names.
 */
export interface RequestNames {
    subjectName?: string | null;
    subject?: string | null;
    subjectAlternativeNames?: string[] | string | null;
    hasNameOverrides?: boolean | null;
    effectiveSubjectName?: string | null;
    effectiveSubjectAlternativeNames?: string[] | null;
    supersedesCertificateId?: string | null;
    supersedesCertificateSubject?: string | null;
    supersedesCertificateSubjectAlternativeNames?: string[] | null;
}

/** A SAN list as sent: an array, or the JSON text of one. */
function sanList(value: string[] | string | null | undefined): string[] {
    if (Array.isArray(value)) return value;
    if (typeof value !== 'string' || !value.trim()) return [];
    try {
        const parsed = JSON.parse(value);
        return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
        return [];
    }
}

/** The subject the request was made with. */
export function requestedSubject(request: RequestNames): string {
    return request.subjectName || request.subject || '';
}

/**
 * The subject issuing the request gives its certificate: the server's effective subject (an empty
 * one included), else the requested one. For a request whose names are unreadable
 * (namesUnreadable) that fallback is not what would be issued, so the names are not shown as such.
 */
export function subjectToIssue(request: RequestNames): string {
    return request.effectiveSubjectName ?? requestedSubject(request);
}

/** The SANs issuing the request gives its certificate: the server's effective SANs, else the requested ones. */
export function sansToIssue(request: RequestNames): string[] {
    return request.effectiveSubjectAlternativeNames ?? sanList(request.subjectAlternativeNames);
}

/** The SANs to issue as one line, empty when there are none. */
export function sansToIssueText(request: RequestNames): string {
    return sansToIssue(request).join(', ');
}

/**
 * Whether the request's names need showing beside the ones they replace: it replaces a
 * certificate (a reissue that waited for approval), or carries overrides, so the names it was
 * made with are not the ones it will be issued under.
 */
export function showsNamesToIssue(request: RequestNames): boolean {
    return !!request.supersedesCertificateId || !!request.hasNameOverrides;
}

/**
 * Whether the names a request would be issued under cannot be read: it replaces a certificate or
 * carries overrides, so its requested names are not the ones it would be issued under, and the
 * server sent no effective names. Issuing it is refused for the same reason.
 */
export function namesUnreadable(request: RequestNames): boolean {
    return showsNamesToIssue(request) && (request.effectiveSubjectName == null || request.effectiveSubjectAlternativeNames == null);
}

/** The warning shown in place of the names to issue when they cannot be read. */
export const NAMES_UNREADABLE_WARNING =
    'The names this request would be issued under cannot be read, so issuing it will be refused. Reject or cancel it, then make a new request.';

/** What the names to issue are compared with, and what that is called. */
export interface NamesBefore {
    label: string;
    subject: string;
    sans: string[];
}

/** The names the names to issue replace: the replaced certificate's, or the requested ones under overrides; null when neither. */
export function namesBefore(request: RequestNames): NamesBefore | null {
    if (request.supersedesCertificateId)
        return {
            label: 'Replaced certificate',
            subject: request.supersedesCertificateSubject || '',
            sans: request.supersedesCertificateSubjectAlternativeNames ?? [],
        };
    if (request.hasNameOverrides)
        return { label: 'As requested', subject: requestedSubject(request), sans: sanList(request.subjectAlternativeNames) };
    return null;
}

/** A SAN as compared for display: its type in upper case, its value as given. */
function sanKey(san: string): string {
    const colon = san.indexOf(':');
    return colon < 0 ? san : `${san.slice(0, colon).trim().toUpperCase()}:${san.slice(colon + 1).trim()}`;
}

/** What changes between two sets of names: whether the subject differs, and the SANs added and removed. */
export interface NameChanges {
    subjectChanged: boolean;
    added: string[];
    removed: string[];
}

/**
 * The changes from `before` to the names to issue, compared as text (a SAN's type ignoring case).
 * Display only: whether a reissue needs approval is the server's decision.
 */
export function nameChanges(request: RequestNames, before: NamesBefore): NameChanges {
    const after = sansToIssue(request);
    const beforeKeys = new Set(before.sans.map(sanKey));
    const afterKeys = new Set(after.map(sanKey));
    return {
        subjectChanged: before.subject.trim() !== subjectToIssue(request).trim(),
        added: after.filter((s) => !beforeKeys.has(sanKey(s))),
        removed: before.sans.filter((s) => !afterKeys.has(sanKey(s))),
    };
}

/** The one-line summary of the changes, or the words for none. */
export function nameChangesLine(changes: NameChanges): string {
    const parts: string[] = [];
    if (changes.subjectChanged) parts.push('subject changed');
    if (changes.added.length) parts.push(`${changes.added.length} SAN${changes.added.length === 1 ? '' : 's'} added`);
    if (changes.removed.length) parts.push(`${changes.removed.length} SAN${changes.removed.length === 1 ? '' : 's'} removed`);
    return parts.length ? `Changes: ${parts.join(', ')}.` : 'No change of names.';
}

/** What a batch of selected requests changes in names: the line above the comparisons, and one short entry per request that changes them. */
export interface ChangedNamesSummary {
    line: string;
    entries: string[];
}

/**
 * For a bulk approve or issue: how many of the selected requests change names (or whose names
 * cannot be read), each named by its subject with its changes in a few words, so none of them is
 * reachable only by scrolling the comparisons. Null when none does.
 */
export function changedNamesSummary(rows: readonly RequestNames[]): ChangedNamesSummary | null {
    const entries: string[] = [];
    for (const row of rows) {
        if (!showsNamesToIssue(row)) continue;
        const name = (namesUnreadable(row) ? requestedSubject(row) : subjectToIssue(row) || requestedSubject(row)) || '(no subject)';
        if (namesUnreadable(row)) {
            entries.push(`${name}: names cannot be read`);
            continue;
        }
        const before = namesBefore(row);
        if (!before) continue;
        const changes = nameChanges(row, before);
        if (!changes.subjectChanged && changes.added.length === 0 && changes.removed.length === 0) continue;
        entries.push(`${name}: ${nameChangesLine(changes).replace(/^Changes: /, '').replace(/\.$/, '')}`);
    }
    if (entries.length === 0) return null;
    return { line: `${entries.length} of ${rows.length} selected change names:`, entries };
}
