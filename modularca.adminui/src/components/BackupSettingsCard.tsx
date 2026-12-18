import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import {
    ConfigInput, ConfigNumber, ConfigToggle, SaveButton, ScheduleMovedNote, SectionHeader, SettingsMetaContext, cardClass, useSettingsMeta,
} from './SettingsFields';
import { PAGE_CARD_FIELDS } from '../pages/settingsMeta';
import { backupSettingsSummary } from '../pages/backupPage';

/**
 * Backup & Restore: where backups are written, how many are kept and how they are verified.
 * Read from GET /api/v1/admin/config and saved with PUT /api/v1/admin/config/backup, the endpoints
 * the Settings page used for them. The save sends the backup section as it was read, with an empty
 * `schedule`, which the server leaves alone, so a cron edited on the scheduler job page is kept.
 */
export const BackupSettingsCard: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const meta = useSettingsMeta();
    const [backup, setBackup] = useState<any>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [expanded, setExpanded] = useState(false);
    const [saving, setSaving] = useState(false);

    const load = () => {
        apiGet<any>('/api/v1/admin/config', { toast: false })
            .then((c) => { setBackup(c?.backup ?? {}); setError(null); })
            .catch((err) => setError(errorNotice(err, 'The backup settings could not be read.')));
    };
    useEffect(load, []);

    const update = (field: string, value: any) => setBackup((current: any) => ({ ...current, [field]: value }));

    const save = async () => {
        if (!backup) return;
        setSaving(true);
        try {
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/backup', { ...backup, schedule: '' }, requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'Backup settings updated');
            load();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save the backup settings');
        } finally {
            setSaving(false);
        }
    };

    return (
        <SettingsMetaContext.Provider value={meta}>
            <div className={cardClass}>
                <SectionHeader fields={PAGE_CARD_FIELDS.backup} title="Backup Settings" expanded={expanded} onToggle={() => setExpanded(!expanded)}
                    description={backup ? backupSettingsSummary(backup) : 'Loading...'} tag="live" />
                {expanded && (
                    <div className="p-4 border-t border-line space-y-4">
                        {error && <InlineNotice notice={error} />}
                        {backup && (
                            <>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Output Path" value={backup.outputPath} path="backup.outputPath" onChange={(v) => update('outputPath', v)}
                                        hint="Directory archives are written to. A relative path resolves from the application directory, so it lives on the same disk as the data it protects." />
                                    <ConfigNumber label="Retention Count" value={backup.retentionCount} path="backup.retentionCount" onChange={(v) => update('retentionCount', v)}
                                        hint="Archives kept on disk. When a new one is written, the oldest beyond this count are deleted." />
                                    <ConfigNumber label="Max Backup Age Days" value={backup.maxBackupAgeDays} path="backup.maxBackupAgeDays" onChange={(v) => update('maxBackupAgeDays', v)}
                                        hint="If the newest archive is older than this when the verification job runs, it raises a Critical BackupStale alert." />
                                    <ConfigToggle label="Verify on Schedule" checked={backup.verifyOnSchedule ?? true} path="backup.verifyOnSchedule" onChange={(v) => update('verifyOnSchedule', v)}
                                        hint="Each scheduled run also checks the newest archives: an encrypted archive's header (nothing is decrypted), a plain archive's structure. The result shows in the Verified column. Off means a bad archive is found only when you need it." />
                                    <ConfigNumber label="Verify Count" value={backup.verifyCount} path="backup.verifyCount" onChange={(v) => update('verifyCount', v)}
                                        hint="How many of the newest archives each verification run checks. 1 checks only the latest, so corruption in the one before it goes unnoticed." />
                                </div>
                                <ScheduleMovedNote job="BackupCreation" />
                                <SaveButton saving={saving} onClick={save} label="Save Backup Settings" />
                            </>
                        )}
                    </div>
                )}
            </div>
        </SettingsMetaContext.Provider>
    );
};

export default BackupSettingsCard;
