import React, { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { Chevron } from '@shared/components/Chevron';
import { actionButtonPrimary } from '@shared/components/actionButtons';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { StepUpOps, type InstanceModeStatus } from '@shared/generated';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import ConfirmModal from './ConfirmModal';
import {
    INSTANCE_MODE_ANCHOR, INSTANCE_MODE_CHANGED_EVENT, INSTANCE_MODE_OPTIONS, INSTANCE_MODE_PATH, type InstanceModeName,
    modeChangeBlocked, modeName, modeOption, modeTitle, modeSetText, crlDeadlineText,
} from '../pages/instanceMode';

const MODE_PATH = '/api/v1/admin/instance-mode';

const formatWhen = (iso: string) =>
    new Date(iso).toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

const modeBadge = (mode: InstanceModeName) => (
    <StatusBadge status={mode === 'full' ? 'active' : mode === 'dr' ? 'locked' : 'expired'} label={modeTitle(mode)} />
);

/** Reads the instance mode once; `setStatus` takes a status the server returned after a change. */
function useInstanceMode() {
    const [status, setStatus] = useState<InstanceModeStatus | null>(null);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    useEffect(() => {
        let cancelled = false;
        apiGet<InstanceModeStatus>(MODE_PATH, { toast: false })
            .then((s) => { if (!cancelled) setStatus(s); })
            .catch((err) => { if (!cancelled) setLoadError(errorNotice(err, 'The instance mode could not be read.')); });
        return () => { cancelled = true; };
    }, []);
    return { status, setStatus, loadError };
}

/**
 * System Health: the instance mode. A status line with the mode, who set it, when and why, and a
 * collapsed Change mode panel where an administrator sets it by hand with a reason, behind a
 * step-up. The panel opens by itself when the page is opened at its anchor (the mode banner's
 * link). Setting the mode is allowed in every mode, so this is also the way out of DR mode.
 */
export const InstanceModeCard: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const { hash } = useLocation();
    const { status, setStatus, loadError } = useInstanceMode();
    const [open, setOpen] = useState(hash === `#${INSTANCE_MODE_ANCHOR}`);
    const [chosen, setChosen] = useState<InstanceModeName | null>(null);
    const [reason, setReason] = useState('');
    const [confirming, setConfirming] = useState(false);
    const [saving, setSaving] = useState(false);
    const [saveError, setSaveError] = useState<NoticeInput | null>(null);

    const current = status ? modeName(status.mode) : null;
    const selected = chosen ?? current ?? 'full';
    const blocked = modeChangeBlocked(status ? status.mode : null, selected, reason);
    const selectedOption = modeOption(selected);

    const save = async () => {
        setSaving(true);
        setSaveError(null);
        try {
            const next = await apiPutWithMfa<InstanceModeStatus>(
                MODE_PATH, { mode: selected, reason: reason.trim() }, requireStepUp, StepUpOps.SetInstanceMode);
            setStatus(next);
            setChosen(null);
            setReason('');
            window.dispatchEvent(new Event(INSTANCE_MODE_CHANGED_EVENT));
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled')
                setSaveError(errorNotice(err, 'The mode was not changed.'));
        } finally {
            setSaving(false);
            setConfirming(false);
        }
    };

    return (
        <div id={INSTANCE_MODE_ANCHOR} className="bg-raised border border-line rounded-lg overflow-hidden scroll-mt-4">
            <div className="p-4 space-y-2">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <h2 className="text-sm font-semibold text-ink">Instance mode</h2>
                    {current && modeBadge(current)}
                    {status && (
                        <span className="text-xs text-ink-muted">
                            {modeSetText(status, formatWhen)}{status.reason ? ` · Reason: ${status.reason}` : ''}
                        </span>
                    )}
                </div>
                <p className="text-xs text-ink-muted">
                    What this instance may do right now. The instance's hub, when it has one, sets the mode; an administrator can
                    set it here as well, and whoever sets it last wins. It is kept on this host, not in the database.
                </p>
                {loadError && <InlineNotice notice={loadError} />}
                {/* A mode that signs no new CRL has a clock on it: say when the CRLs in force run out. */}
                {status && crlDeadlineText(status) && (
                    <div className="rounded border border-warn/40 bg-warn-soft p-3 max-w-3xl" role="status">
                        <p className="text-xs text-warn">{crlDeadlineText(status)}</p>
                    </div>
                )}
            </div>

            {status && (
                <>
                    <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
                        className="w-full px-4 py-2 flex items-center gap-2 text-left border-t border-line bg-sunken hover:bg-hover transition-colors">
                        <span className="text-ink-muted text-xs"><Chevron open={open} className="w-3 h-3" /></span>
                        <span className="text-sm font-semibold text-ink">Change mode</span>
                    </button>
                    {open && (
                        <div className="p-4 border-t border-line space-y-4">
                            <fieldset className="space-y-2">
                                <legend className={labelClass}>Set the mode</legend>
                                {INSTANCE_MODE_OPTIONS.map((option) => (
                                    <label key={option.value} className="flex items-start gap-3 p-3 border border-line rounded cursor-pointer hover:bg-hover">
                                        <input
                                            type="radio"
                                            name="instance-mode"
                                            className="mt-0.5"
                                            checked={selected === option.value}
                                            onChange={() => setChosen(option.value)}
                                        />
                                        <span className="text-xs">
                                            <span className="font-semibold text-ink">{option.label}</span>
                                            {current === option.value && <span className="text-ink-muted"> (current)</span>}
                                            <span className="block text-ink-muted mt-0.5">{option.summary}</span>
                                            <span className="block text-ink-muted mt-0.5"><span className="text-ink">Stops:</span> {option.stops}</span>
                                            <span className="block text-ink-muted mt-0.5"><span className="text-ink">Keeps:</span> {option.keeps}</span>
                                        </span>
                                    </label>
                                ))}
                            </fieldset>

                            <div>
                                <label htmlFor="instance-mode-reason" className={labelClass}>Reason</label>
                                <input
                                    id="instance-mode-reason"
                                    className={inputClass}
                                    value={reason}
                                    maxLength={500}
                                    autoComplete="off"
                                    placeholder="Why the mode is being changed"
                                    onChange={(e) => setReason(e.target.value)}
                                />
                                <FieldHint>Recorded in the audit trail and shown here beside the mode.</FieldHint>
                                {status.hubConnection && (
                                    <FieldHint tone="warn">
                                        This instance has a hub connection. The hub can set the mode again at any time, and what it sets replaces what is set here.
                                    </FieldHint>
                                )}
                            </div>

                            {saveError && <InlineNotice notice={saveError} />}

                            <div className="flex items-center gap-3">
                                <button
                                    type="button"
                                    className={actionButtonPrimary}
                                    disabled={saving || selected === current || blocked !== null}
                                    title={blocked ?? undefined}
                                    onClick={() => setConfirming(true)}
                                >
                                    {saving ? 'Setting...' : `Set ${selectedOption.label === 'DR mode' ? 'DR mode' : `${selectedOption.label.toLowerCase()} mode`}`}
                                </button>
                                {blocked && current !== selected && <span className="text-xs text-ink-muted">{blocked}</span>}
                            </div>

                            <ConfirmModal
                                isOpen={confirming}
                                title={`Set ${modeTitle(selected).toLowerCase().replace('dr mode', 'DR mode')}`}
                                message={
                                    <span className="block space-y-2">
                                        <span className="block">{selectedOption.summary}</span>
                                        <span className="block"><span className="font-semibold">Stops:</span> {selectedOption.stops}</span>
                                        <span className="block"><span className="font-semibold">Keeps:</span> {selectedOption.keeps}</span>
                                    </span>
                                }
                                confirmLabel="Set mode"
                                tone={selected === 'full' ? 'accent' : selected === 'dr' ? 'crit' : 'warn'}
                                loading={saving}
                                onConfirm={save}
                                onCancel={() => setConfirming(false)}
                            />
                        </div>
                    )}
                </>
            )}
        </div>
    );
};

/** Settings, General: the mode in one line, and where it is changed. */
export const InstanceModeLine: React.FC = () => {
    const { status, loadError } = useInstanceMode();
    const current = status ? modeName(status.mode) : null;
    return (
        <div className="bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span className="text-sm font-semibold text-ink">Instance mode</span>
            {current && modeBadge(current)}
            {status && <span className="text-ink-muted">{modeSetText(status, formatWhen)}</span>}
            {loadError && <span className="text-ink-muted">The mode could not be read.</span>}
            <Link to={INSTANCE_MODE_PATH} className="ml-auto text-accent-ink underline hover:no-underline">Instance mode is on System Health</Link>
        </div>
    );
};

export default InstanceModeCard;
