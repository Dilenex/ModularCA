import React, { useId, useState } from 'react';
import type { CapabilityHoldingDto, GroupAccessDto } from '@shared/generated';
import { Chevron } from '@shared/components/Chevron';
import { GatedLink } from './GatedLink';
import {
    CAPABILITY_LIST_CLASS, CAPABILITY_ROW_CLASS, capabilityCountText, holdingsByArea, scopeText, sourceText,
} from '../pages/accessText';

/**
 * Capabilities in plain words, by area, each with where it comes from: the "What members can do"
 * of a group's page and the per-group lists of a user's page. What is held is the server's
 * answer; this only lays it out. Whether an endpoint checks a capability yet is for the role
 * page to say, so it is not said here.
 */
const AccessSummary: React.FC<{ holdings: readonly CapabilityHoldingDto[]; showSources?: boolean; empty?: string }> = ({ holdings, showSources = true, empty }) => {
    if (holdings.length === 0) return <p className="text-sm text-ink-muted">{empty ?? 'Nothing.'}</p>;
    return (
        <div className="space-y-3">
            {holdingsByArea(holdings).map((section) => (
                <div key={section.area}>
                    <div className="label-caps text-ink-muted mb-1">{section.area}</div>
                    <ul className={CAPABILITY_LIST_CLASS}>
                        {section.holdings.map((h) => (
                            <li key={h.capability} className={CAPABILITY_ROW_CLASS}>
                                <span className="text-ink">{h.label}</span>
                                {showSources && <span className="text-xs text-ink-muted">{h.sources.map(sourceText).join('; ')}</span>}
                            </li>
                        ))}
                    </ul>
                </div>
            ))}
        </div>
    );
};

/**
 * One group on an account's page: a heading with the group, where it applies, its base role and
 * how many capabilities it gives, and the list itself behind it, closed until opened.
 */
export const GroupAccessSection: React.FC<{ group: GroupAccessDto }> = ({ group }) => {
    const [open, setOpen] = useState(false);
    const listId = useId();
    return (
        <div className="space-y-2">
            <div className="flex items-center gap-x-3 gap-y-1 flex-wrap">
                <h4 className="text-sm font-semibold text-ink">
                    Through <GatedLink to={`/groups/${group.groupId}`} className="text-accent-ink hover:underline">{group.displayName}</GatedLink>
                </h4>
                <span className="text-xs text-ink-muted">{scopeText(group.appliesTo)} · Base role {group.baseRole?.name ?? 'none'}</span>
                <button type="button" aria-expanded={open} aria-controls={listId} onClick={() => setOpen((o) => !o)}
                    className="inline-flex items-center gap-1 text-xs text-accent-ink hover:underline">
                    {capabilityCountText(group.capabilities.length, group.everything)}
                    <Chevron open={open} className="w-2.5 h-2.5" />
                </button>
            </div>
            {open && (
                <div id={listId}>
                    {group.everything
                        ? <p className="text-sm text-ink">Everything, on every CA: this system group holds instance administration.</p>
                        : <AccessSummary holdings={group.capabilities} empty="Nothing: the group holds no role." />}
                </div>
            )}
        </div>
    );
};

export default AccessSummary;
