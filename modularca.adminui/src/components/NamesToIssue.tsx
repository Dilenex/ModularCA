import React from 'react';
import { NAMES_UNREADABLE_WARNING, nameChanges, nameChangesLine, namesBefore, namesUnreadable, sansToIssue, subjectToIssue, type RequestNames } from '../pages/requestNames';

/** One side of the comparison: a heading, the subject and the SANs, with the changed ones marked. */
const NamesColumn: React.FC<{ heading: string; subject: string; sans: string[]; subjectMark?: string; marked?: Set<string>; mark?: string }> = ({ heading, subject, sans, subjectMark, marked, mark }) => (
    <div className="min-w-0 space-y-0.5">
        <div className="font-semibold text-ink">{heading}</div>
        <div className="break-all">
            <span className="text-ink-muted">Subject:</span> {subject || '(none)'}
            {subjectMark && <span className="ml-1 whitespace-nowrap font-semibold text-ink">({subjectMark})</span>}
        </div>
        <div className="text-ink-muted">SANs:{sans.length === 0 && ' (none)'}</div>
        {sans.length > 0 && (
            <ul className="space-y-0.5">
                {sans.map((s) => (
                    <li key={s} className="break-all pl-2">
                        {s}{marked?.has(s) && mark && <span className="ml-1 whitespace-nowrap font-semibold text-ink">({mark})</span>}
                    </li>
                ))}
            </ul>
        )}
    </div>
);

/**
 * The names a request will be issued under, labeled "Names to be issued", beside the names they
 * replace (the replaced certificate's, or the requested ones under overrides) with each change
 * marked and summed up, so an approver or issuer sees exactly what will be signed. When those
 * names cannot be read, a warning says so in their place, beside the names they would replace.
 */
export const NamesToIssue: React.FC<{ request: RequestNames }> = ({ request }) => {
    const subject = subjectToIssue(request);
    const sans = sansToIssue(request);
    const before = namesBefore(request);
    if (namesUnreadable(request))
        return (
            <div className="space-y-2" data-names-to-issue>
                <p className="text-xs font-semibold text-warn">{NAMES_UNREADABLE_WARNING}</p>
                {before && <div className="text-xs"><NamesColumn heading={before.label} subject={before.subject} sans={before.sans} /></div>}
            </div>
        );
    if (!before)
        return <NamesColumn heading="Names to be issued" subject={subject} sans={sans} />;
    const changes = nameChanges(request, before);
    return (
        <div className="space-y-2" data-names-to-issue>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <NamesColumn heading="Names to be issued" subject={subject} sans={sans}
                    subjectMark={changes.subjectChanged ? 'changed' : undefined} marked={new Set(changes.added)} mark="added" />
                <NamesColumn heading={before.label} subject={before.subject} sans={before.sans}
                    marked={new Set(changes.removed)} mark="removed" />
            </div>
            <p className="text-xs font-semibold text-ink">{nameChangesLine(changes)}</p>
        </div>
    );
};

export default NamesToIssue;
