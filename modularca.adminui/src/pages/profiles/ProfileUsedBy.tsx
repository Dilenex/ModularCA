import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { ProfileUsageModel } from '@shared/generated';
import { apiGet } from '../../api/client';
import ConfirmModal from '../../components/ConfirmModal';
import { actionButtonDanger } from '@shared/components/actionButtons';
import { Tag } from '@shared/components/cards/StatusBadge';
import { PROFILE_TYPES, type ProfileType } from './profileRoutes';
import { UNUSED_TITLE, countedLines, deleteDisabledReason, historyLine, listedUnused, usagePath, userKindLabel, userLink, userText } from './profileUsage';

/**
 * What uses one profile, from GET .../usage (the answer that also refuses its delete). Loads
 * again when `refresh` changes; null while loading or when it could not be read.
 */
export function useProfileUsage(type: ProfileType, id: string | null | undefined, refresh: unknown = 0): { usage: ProfileUsageModel | null; loading: boolean; failed: boolean } {
    const [usage, setUsage] = useState<ProfileUsageModel | null>(null);
    const [loading, setLoading] = useState(false);
    const [failed, setFailed] = useState(false);
    useEffect(() => {
        if (!id) { setUsage(null); return; }
        let active = true;
        setLoading(true);
        setFailed(false);
        setUsage(null);
        apiGet<ProfileUsageModel>(usagePath(type, id))
            .then((u) => { if (active) setUsage(u); })
            .catch(() => { if (active) setFailed(true); })
            .finally(() => { if (active) setLoading(false); });
        return () => { active = false; };
    }, [type, id, refresh]);
    return { usage, loading, failed };
}

/** The Used by list: each user the caller may see, by kind, linked where it has a page; then what is only counted, then history. */
export const UsedByList: React.FC<{ usage: ProfileUsageModel }> = ({ usage }) => {
    const counted = countedLines(usage);
    const history = historyLine(usage);
    if (!usage.systemPurpose && usage.users.length === 0 && counted.length === 0 && !history)
        return <p className="text-sm text-ink-muted">Nothing uses this profile.</p>;
    return (
        <div className="space-y-1">
            {usage.systemPurpose && <p className="text-sm text-ink">Found by its name: {usage.systemPurpose}.</p>}
            {usage.users.length > 0 && (
                <ul className="text-sm space-y-0.5">
                    {usage.users.map((u, i) => {
                        const to = userLink(u);
                        return (
                            <li key={`${u.kind}-${u.id ?? u.name}-${i}`} className="flex gap-2">
                                <span className="text-ink-muted w-36 shrink-0">{userKindLabel(u)}</span>
                                {to ? <Link to={to} className="text-accent-ink hover:underline">{userText(u)}</Link> : <span className="text-ink">{userText(u)}</span>}
                            </li>
                        );
                    })}
                </ul>
            )}
            {counted.map((line) => <p key={line} className="text-sm text-ink">{line}</p>)}
            {history && <p className="text-sm text-ink-muted">{history}</p>}
        </div>
    );
};

/** A profile's Used by list, loaded on its own: for the side panel and the profile's page. */
export const ProfileUsedBy: React.FC<{ type: ProfileType; id: string; refresh?: unknown }> = ({ type, id, refresh }) => {
    const { usage, loading, failed } = useProfileUsage(type, id, refresh);
    if (loading) return <p className="text-sm text-ink-muted">Loading…</p>;
    if (failed || !usage) return <p className="text-sm text-ink-muted">What uses it could not be read.</p>;
    return <UsedByList usage={usage} />;
};

/** The "Unused" mark beside a profile's name in a list, from the list's own `inUse`. */
export const UnusedTag: React.FC<{ profile: { inUse?: boolean | null } }> = ({ profile }) =>
    listedUnused(profile) ? <span title={UNUSED_TITLE} className="shrink-0"><Tag label="Unused" /></span> : null;

/** The side panel's Used by block: its label and rows at the size of the fields above it. */
export const DrawerUsedBy: React.FC<{ type: ProfileType; id: string }> = ({ type, id }) => (
    <div className="py-2">
        <span className="label-caps">Used by</span>
        <div className="mt-1"><ProfileUsedBy type={type} id={id} /></div>
    </div>
);

/**
 * The Delete button of a profile's page: disabled, with the reason beside it, while the profile
 * is in use or has history, as the server would refuse it.
 */
export const ProfileDeleteButton: React.FC<{ usage: ProfileUsageModel | null; loading?: boolean; deleting?: boolean; onClick: () => void }> = ({ usage, loading, deleting, onClick }) => {
    const reason = deleteDisabledReason(usage);
    return (
        <span className="inline-flex items-center gap-2">
            {reason && <span className="text-xs text-ink-muted">{reason}</span>}
            <button onClick={onClick} disabled={!!reason || loading || deleting} title={reason ?? undefined} className={actionButtonDanger}>Delete</button>
        </span>
    );
};

/**
 * The confirmation a list's Delete opens: it reads what uses the profile first and, while
 * anything does, says so and keeps Delete disabled.
 */
export const ProfileDeleteModal: React.FC<{
    type: ProfileType;
    profile: { id: string; name: string } | null;
    deleting: boolean;
    onConfirm: () => void;
    onCancel: () => void;
}> = ({ type, profile, deleting, onConfirm, onCancel }) => {
    const { usage, loading, failed } = useProfileUsage(type, profile?.id ?? null);
    const noun = PROFILE_TYPES[type].noun;
    const blocked = usage?.deleteBlockedReason ?? null;
    const message = !profile ? '' : loading ? 'Checking what uses it…' : blocked && usage ? (
        <div className="space-y-2">
            <p>{blocked}</p>
            <UsedByList usage={usage} />
        </div>
    ) : failed
        ? `Delete ${noun} "${profile.name}"? What uses it could not be read; the server refuses the delete if anything does.`
        : `Delete ${noun} "${profile.name}"? This cannot be undone.`;
    const title = `Delete ${noun.charAt(0).toUpperCase()}${noun.slice(1)}`;
    return (
        <ConfirmModal
            isOpen={!!profile}
            title={title}
            message={message}
            confirmLabel="Delete"
            tone="crit"
            loading={deleting}
            confirmDisabled={loading || !!blocked}
            onConfirm={onConfirm}
            onCancel={onCancel}
        />
    );
};
