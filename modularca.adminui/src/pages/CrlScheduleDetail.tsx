import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate } from 'react-router-dom';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { crlScheduleCards } from './detailPageLayout';
import { useStepUp } from '../components/StepUpMfaContext';
import { StepUpOps, type CrlConfigurationDto } from '@shared/generated';
import { inputClass as inputCls, labelClass as labelCls } from '@shared/components/forms';
import { actionButton } from '@shared/components/actionButtons';
import { CronText } from './schedulerUi';
import { listDate } from './listDisplay';
import { type CaCrlRow, crlRowName, disableMessage, overlapText, toTimeSpan } from './crlStatus';
import { CrlIntervalField, CrlOverlapField } from './crlScheduleFields';
import { crlScheduleTabTitle, useRecordTitle } from '../hooks/useRecordTitle';

/// <summary>
/// One CRL schedule: its CA's current CRL and the schedule. Edit changes the intervals, the overlap
/// and the description. Turn Off asks first, naming the CA and when its current CRL runs out. A
/// schedule is not deleted from the console: its CRLs are kept under it.
/// </summary>
const CrlScheduleDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();

    const [schedule, setSchedule] = useState<CrlConfigurationDto | null>(null);
    const [current, setCurrent] = useState<CaCrlRow | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);
    const [confirmOff, setConfirmOff] = useState(false);
    const [toggling, setToggling] = useState(false);

    const emptyForm = { updateInterval: '', overlapPeriod: '', deltaInterval: '', description: '' };
    const [form, setForm] = useState(emptyForm);
    const [initialForm, setInitialForm] = useState(emptyForm);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<CrlConfigurationDto>(`/api/v1/admin/crl-schedules/${id}`),
            apiGet<CaCrlRow[]>('/api/v1/admin/crl-schedules/current').catch(() => [] as CaCrlRow[]),
        ])
            .then(([s, rows]) => {
                if (cancelled) return;
                setSchedule(s);
                setCurrent((Array.isArray(rows) ? rows : []).find((r) => r.caCertificateId === s.caCertificateId) ?? null);
                const f = {
                    updateInterval: s.updateInterval || '',
                    overlapPeriod: s.overlapPeriod ? String(s.overlapPeriod) : '',
                    deltaInterval: s.deltaInterval || '',
                    description: s.description || '',
                };
                setForm(f);
                setInitialForm(f);
                setLoading(false);
            })
            .catch((err) => {
                if (cancelled) return;
                if (err?.status === 404) setSchedule(null);
                else setError(errorNotice(err, 'The schedule could not be loaded.'));
                setLoading(false);
            });
        return () => { cancelled = true; };
    }, [id, refresh]);

    const dirty = JSON.stringify(form) !== JSON.stringify(initialForm);
    useRecordTitle(crlScheduleTabTitle(current ? crlRowName(current) : schedule?.caName));

    const handleSave = async () => {
        if (!schedule) return;
        const overlapPeriod = toTimeSpan(form.overlapPeriod);
        if (overlapPeriod === null) {
            const msg = "Overlap must look like '1h', '30m', '1h30m', or 'hh:mm:ss'.";
            showToast('error', msg);
            throw new Error(msg);
        }
        try {
            await apiPutWithMfa(`/api/v1/admin/crl-schedules/${schedule.id}`, {
                updateInterval: form.updateInterval.trim(),
                overlapPeriod,
                deltaInterval: form.deltaInterval.trim(),
                description: form.description,
                isDelta: schedule.isDelta ?? false,
            }, requireStepUp, StepUpOps.UpdateCrlSchedule, schedule.id);
            showToast('success', 'CRL schedule updated');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'The schedule could not be updated.');
            throw err;
        }
    };

    const setEnabled = async (enabled: boolean) => {
        if (!schedule) return;
        setToggling(true);
        try {
            await apiPutWithMfa(`/api/v1/admin/crl-schedules/${schedule.id}/status`, { enabled }, requireStepUp, StepUpOps.ToggleCrlSchedule, schedule.id);
            showToast('success', enabled ? 'CRL schedule turned on' : 'CRL schedule turned off');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'The schedule could not be changed.');
        } finally {
            setToggling(false);
            setConfirmOff(false);
        }
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <InlineNotice notice={error} />;
    if (!schedule) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">CRL schedule not found.</p>
            <button onClick={() => navigate('/distribution?tab=crl')} className={actionButton}>Back to CA Distribution</button>
        </div>
    );

    const s = schedule;
    const caName = current ? crlRowName(current) : (s.caName || 'this CA');

    return (
        <DetailPage
            breadcrumbs={[{ label: 'CA Distribution', to: '/distribution?tab=crl' }, { label: 'CRL Schedules' }, { label: s.name }]}
            title={s.name}
            status={<StatusBadge status={s.enabled ? 'enabled' : 'disabled'} label={s.enabled ? 'On' : 'Off'} />}
            subtitle={s.caName || undefined}
            backTo="/distribution?tab=crl"
            editable
            onSave={handleSave}
            onCancel={() => setForm(initialForm)}
            saveDisabled={!dirty || !form.updateInterval.trim()}
            actions={
                <button onClick={() => (s.enabled ? setConfirmOff(true) : setEnabled(true))} disabled={toggling} className={actionButton}>
                    {s.enabled ? 'Turn Off' : 'Turn On'}
                </button>
            }
        >
            {(mode) => ({
                cards: detailCards(crlScheduleCards({ mode }), {
                    current: (
                        <DetailSection title="Current CRL">
                            <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                                <DetailField label="CA" value={caName} />
                                <DetailField label="CRL Number" value={current?.crlNumber != null ? String(current.crlNumber) : '-'} />
                                <DetailField label="Entries" value={current?.entryCount != null ? current.entryCount.toLocaleString('en-US') : '-'} />
                                <DetailField label="Published" value={listDate(current?.thisUpdate)} />
                                <DetailField label="Valid Until" value={listDate(current?.nextUpdate)} />
                            </div>
                        </DetailSection>
                    ),
                    schedule: (
                        <DetailSection title="Schedule">
                            <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                                <DetailField label="Status" value={s.enabled ? 'On' : 'Off'} />
                                <DetailField label="Update Interval" value={<CronText expression={s.updateInterval} at={s.nextUpdateUtc} hour12 />} />
                                <DetailField label="Next Run" value={s.enabled ? listDate(s.nextUpdateUtc) : '-'} />
                                <DetailField label="Delta Interval" value={s.deltaInterval ? <CronText expression={s.deltaInterval} hour12 /> : '-'} />
                                <DetailField label="Overlap" value={overlapText(s.overlapPeriod ? String(s.overlapPeriod) : null)} />
                                <DetailField label="Description" value={s.description || '-'} />
                            </div>
                        </DetailSection>
                    ),
                    form: (
                        <DetailSection title="Edit CRL Schedule">
                            <div className="space-y-4">
                                <CrlIntervalField value={form.updateInterval} onChange={(updateInterval) => setForm({ ...form, updateInterval })} />
                                <CrlIntervalField label="Delta interval" allowNone value={form.deltaInterval} onChange={(deltaInterval) => setForm({ ...form, deltaInterval })} />
                                <CrlOverlapField value={form.overlapPeriod} onChange={(overlapPeriod) => setForm({ ...form, overlapPeriod })} />
                                <div>
                                    <label className={labelCls}>Description</label>
                                    <input type="text" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className={inputCls} />
                                </div>
                            </div>
                        </DetailSection>
                    ),
                }),
                dialogs: (
                    <ConfirmModal
                        isOpen={confirmOff}
                        title="Turn Off CRL Schedule"
                        tone="warn"
                        message={disableMessage(caName, current?.nextUpdate)}
                        confirmLabel="Turn Off"
                        loading={toggling}
                        onConfirm={() => setEnabled(false)}
                        onCancel={() => setConfirmOff(false)}
                    />
                ),
            })}
        </DetailPage>
    );
};

export default CrlScheduleDetail;
