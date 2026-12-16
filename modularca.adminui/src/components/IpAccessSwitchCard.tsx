import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { invalidItems, listFromValue } from '@shared/components/chipList';
import { validatePathPrefix } from '@shared/validators';
import { apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { ConfigChips, ConfigToggle, SaveButton, SectionHeader, SettingsMetaContext, cardClass, useSettingsMeta } from './SettingsFields';
import { PAGE_CARD_FIELDS } from '../pages/settingsMeta';
import { LockoutWarning, checkLockout, useLockoutConfirm, useLockoutPreview } from './IpAccessLockout';

export interface IpAccessSwitch { enabled: boolean; exemptPaths: string[] }

/**
 * The IP access master switch and the exempt paths, for system administrators. Saved with
 * PUT /api/v1/admin/config/ip-whitelist and an update-config step-up, the endpoint and body the
 * Settings card used. That endpoint spends the step-up before its lock-out check, so the change is
 * checked first with lockout-check and, once confirmed, sent with acknowledgeLockout.
 */
export const IpAccessSwitchCard: React.FC<{ value: IpAccessSwitch | null; error: NoticeInput | null; onSaved: () => void }> = ({ value, error, onSaved }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const meta = useSettingsMeta();
    const { confirmLockout, lockoutModal } = useLockoutConfirm();
    const [expanded, setExpanded] = useState(false);
    const [draft, setDraft] = useState<IpAccessSwitch | null>(value);
    const [saving, setSaving] = useState(false);

    useEffect(() => { setDraft(value); }, [value]);

    const dirty = !!draft && !!value
        && (draft.enabled !== value.enabled || JSON.stringify(draft.exemptPaths) !== JSON.stringify(value.exemptPaths));
    const preview = useLockoutPreview(dirty && draft ? { enforce: draft.enabled, exemptPaths: draft.exemptPaths } : null);
    const bad = draft ? invalidItems(draft.exemptPaths, validatePathPrefix) : [];

    const save = async () => {
        if (!draft) return;
        setSaving(true);
        try {
            const lockout = await checkLockout({ enforce: draft.enabled, exemptPaths: draft.exemptPaths });
            let acknowledge = false;
            if (lockout?.locksOut) {
                if (!(await confirmLockout(lockout))) return;
                acknowledge = true;
            }
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/ip-whitelist',
                { enabled: draft.enabled, exemptPaths: draft.exemptPaths, ...(acknowledge ? { acknowledgeLockout: true } : {}) },
                requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'IP access settings updated');
            onSaved();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save the IP access settings');
        } finally {
            setSaving(false);
        }
    };

    return (
        <SettingsMetaContext.Provider value={meta}>
            <div className={cardClass}>
                <SectionHeader fields={PAGE_CARD_FIELDS.ipAccess} title="Master Switch and Exempt Paths" expanded={expanded} onToggle={() => setExpanded(!expanded)}
                    description={value ? `${value.enabled ? 'On' : 'Off'} · ${value.exemptPaths.length} exempt path${value.exemptPaths.length === 1 ? '' : 's'}` : 'Loading...'} tag="live" />
                {expanded && (
                    <div className="p-4 border-t border-line space-y-4">
                        {error && <InlineNotice notice={error} />}
                        {draft && (
                            <>
                                <ConfigToggle label="Master switch" checked={draft.enabled} path="ipWhitelist.enabled"
                                    onChange={(v) => setDraft({ ...draft, enabled: v })}
                                    hintTone={draft.enabled ? 'muted' : 'warn'}
                                    hint={draft.enabled
                                        ? 'On: each request is matched against the rules below. Turning it off sets every rule aside at once.'
                                        : 'Off: every rule below is ignored and every address reaches every endpoint.'} />
                                <ConfigChips label="Exempt Paths" value={listFromValue(draft.exemptPaths)} path="ipWhitelist.exemptPaths"
                                    onChange={(v) => setDraft({ ...draft, exemptPaths: v })}
                                    validate={validatePathPrefix} mono placeholder="/api/v1/public/ca"
                                    hint="Path prefixes that always pass, whatever the rules say. A prefix covers every path that starts with it." />
                                <LockoutWarning lockout={preview} />
                                <SaveButton saving={saving} onClick={save} label="Save Master Switch and Exempt Paths" disabled={!dirty}
                                    blockedReason={bad.length ? `Fix the exempt paths marked invalid: ${bad.join(', ')}` : null} />
                            </>
                        )}
                    </div>
                )}
            </div>
            {lockoutModal}
        </SettingsMetaContext.Provider>
    );
};
