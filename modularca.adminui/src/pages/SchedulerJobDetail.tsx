import React, { useCallback, useEffect, useRef, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate } from 'react-router-dom';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { schedulerJobCards } from './detailPageLayout';
import {
    type SchedulerJob,
    type SchedulerJobUpdate,
    getSchedulerJobs,
    runSchedulerJob,
    setSchedulerJobEnabled,
    updateSchedulerJob,
} from '../api/scheduler';
import { inputClass as inputCls, labelClass as labelCls, FieldHint } from '@shared/components/forms';
import { actionButton } from '@shared/components/actionButtons';
import { useVisibleInterval } from '../hooks/useVisibleInterval';
import { readCron, scheduleText } from './cronReading';
import { CONTINUOUS_JOBS, followsNote, schedulerJobInfo } from './schedulerJobCatalog';
import { CronText, JobDescription, JobResultBadge, NO_RUN, OverdueBadge, RunTime } from './schedulerUi';
import { SCHEDULES_REFRESH_MS, parseUtc } from './schedulesModel';

const CRON_5_FIELD = /^\s*\S+\s+\S+\s+\S+\s+\S+\s+\S+\s*$/;

/** Mounted only while the page is in View mode, so the job is never re-fetched under an edit. */
const RefreshWhileViewing: React.FC<{ onRefresh: () => void }> = ({ onRefresh }) => {
    useVisibleInterval(onRefresh, SCHEDULES_REFRESH_MS);
    return null;
};

/// <summary>
/// Editable detail page for a single scheduler job (keyed by name). View shows what the job does
/// and its run state, and reloads every 30 seconds while the browser tab is visible; Edit changes
/// the cron expression and timeout (step-up MFA). Run Now / Enable / Disable live in the action bar.
/// </summary>
const SchedulerJobDetail: React.FC = () => {
    const { name } = useParams<{ name: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();

    const [job, setJob] = useState<SchedulerJob | null>(null);
    const [allJobs, setAllJobs] = useState<SchedulerJob[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [now, setNow] = useState<number>(Date.now());
    const latest = useRef(0);

    const [cron, setCron] = useState('');
    const [timeout, setTimeoutVal] = useState('');
    const [initialForm, setInitialForm] = useState({ cron: '', timeout: '' });
    const [confirmRun, setConfirmRun] = useState(false);
    const [running, setRunning] = useState(false);
    // Disable is confirmed by name (Enable is not): turning off the nightly backup or
    // auto-renewal is silent and only noticed when something that should have happened did not.
    const [confirmDisable, setConfirmDisable] = useState(false);
    const [toggling, setToggling] = useState(false);

    /** Loads the job. The first load shows "Loading…"; later ones keep the page and its mode. */
    const load = useCallback(async (background: boolean) => {
        const seq = ++latest.current;
        try {
            const jobs = await getSchedulerJobs();
            if (seq !== latest.current) return;
            const j = jobs.find((x) => x.name === name) || null;
            setJob(j);
            setAllJobs(jobs);
            if (j) {
                const seeded = { cron: j.cronExpression || '', timeout: String(j.timeoutSeconds ?? '') };
                setCron(seeded.cron);
                setTimeoutVal(seeded.timeout);
                setInitialForm(seeded);
            }
            setError(null);
            setNow(Date.now());
        } catch (err) {
            if (!background && seq === latest.current) setError(errorNotice(err, 'Failed to load job'));
        } finally {
            if (seq === latest.current) setLoading(false);
        }
    }, [name]);

    useEffect(() => {
        setLoading(true);
        load(false);
    }, [load]);

    useVisibleInterval(() => setNow(Date.now()), 1000);

    const cronShapeOk = CRON_5_FIELD.test(cron);
    const timeoutNum = parseInt(timeout, 10);
    const timeoutOk = !timeout || (Number.isFinite(timeoutNum) && timeoutNum > 0);

    const editForm = { cron, timeout };
    const dirty = JSON.stringify(editForm) !== JSON.stringify(initialForm);

    const info = schedulerJobInfo(name ?? '');
    const friendly = info.friendlyName;

    const handleSave = async () => {
        if (!job) return;
        const body: SchedulerJobUpdate = {};
        if (cron && cron !== job.cronExpression) body.cronExpression = cron;
        if (timeout && timeoutNum !== job.timeoutSeconds) body.timeoutSeconds = timeoutNum;
        try {
            await updateSchedulerJob(job.name, body, requireStepUp);
            showToast('success', `Updated ${friendly}`);
            await load(true);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err?.message || 'Failed to update job');
            throw err;
        }
    };

    const handleCancel = () => {
        setCron(initialForm.cron);
        setTimeoutVal(initialForm.timeout);
    };

    const doRun = async () => {
        if (!job) return;
        setRunning(true);
        try {
            await runSchedulerJob(job.name, requireStepUp);
            showToast('success', `Triggered ${friendly}`);
            load(true);
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err?.message || 'Failed to trigger job');
        } finally {
            setRunning(false);
            setConfirmRun(false);
        }
    };

    const toggle = async () => {
        if (!job) return;
        if (CONTINUOUS_JOBS.has(job.name)) { showToast('error', `${friendly} is a continuous job and cannot be disabled.`); return; }
        setToggling(true);
        try {
            await setSchedulerJobEnabled(job.name, !job.enabled, requireStepUp);
            showToast('success', `${friendly} ${job.enabled ? 'disabled' : 'enabled'}`);
            load(true);
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err?.message || 'Failed to toggle job');
        } finally {
            setToggling(false);
            setConfirmDisable(false);
        }
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <InlineNotice notice={error} />;
    if (!job) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Job not found.</p>
            <button onClick={() => navigate('/schedules')} className="px-3 py-1.5 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors">Back to Schedules</button>
        </div>
    );

    const toggleable = !CONTINUOUS_JOBS.has(job.name);
    const editUtc = readCron(cron);
    const editLocal = scheduleText(cron)?.text;
    const editReading = editUtc && editLocal && editLocal !== editUtc ? `${editLocal} (${editUtc})` : editUtc;

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Schedules', to: '/schedules' }, { label: friendly }]}
            title={<>{friendly}{friendly !== job.name && <span className="ml-2 text-xs font-normal data-mono text-ink-muted">{job.name}</span>}</>}
            status={<span className="inline-flex items-center gap-1"><StatusBadge status={job.enabled ? 'enabled' : 'disabled'} /><OverdueBadge overdueSinceUtc={job.overdueSinceUtc} /></span>}
            subtitle={info.description ? <JobDescription name={job.name} /> : undefined}
            backTo="/schedules"
            editable
            onSave={handleSave}
            onCancel={handleCancel}
            saveDisabled={!dirty || !cronShapeOk || !timeoutOk}
            actions={
                <div className="flex items-center gap-2 flex-wrap">
                    <button onClick={() => setConfirmRun(true)} disabled={running}
                        className={actionButton}>
                        {running ? 'Running…' : 'Run Now'}
                    </button>
                    {toggleable && (
                        <button onClick={() => (job.enabled ? setConfirmDisable(true) : toggle())} disabled={toggling}
                            className={actionButton}>
                            {job.enabled ? 'Disable' : 'Enable'}
                        </button>
                    )}
                </div>
            }
        >
            {(mode) => ({
                cards: detailCards(schedulerJobCards({ mode }), {
                    job: (
                    <DetailSection title="Job">
                        <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                            <DetailField label="Internal Name" value={job.name} mono />
                            <DetailField label="Status" value={job.enabled ? 'Enabled' : 'Disabled'} />
                            <DetailField label="Schedule" value={<CronText expression={job.cronExpression} at={job.nextRunUtc} suffix={followsNote(job.name, allJobs)} />} />
                            <DetailField label="Cron Expression" value={job.cronExpression || '-'} mono />
                            <DetailField label="Timeout" value={`${job.timeoutSeconds}s`} />
                            <DetailField label="Last Run" value={job.lastRunUtc ? <RunTime iso={job.lastRunUtc} now={now} withYear /> : 'Never'} />
                            <DetailField label="Last Result" value={<span className="inline-flex"><JobResultBadge result={job.lastResult} /></span>} />
                            {job.lastDurationMs != null && <DetailField label="Last Duration" value={`${job.lastDurationMs} ms`} />}
                            <DetailField label="Next Run" value={job.enabled
                                ? <RunTime iso={job.nextRunUtc} now={now} withYear />
                                : <span className="text-ink-muted" title="Disabled: no run is scheduled">{NO_RUN} (disabled)</span>} />
                            <DetailField label="Consecutive Failures" value={String(job.consecutiveFailureCount)} />
                        </div>
                        {job.lastError && (
                            <div className="mt-2">
                                <span className="label-caps">{job.lastResult === 'cancelled' ? 'Why the Last Run Was Canceled' : 'Last Error'}</span>
                                <pre className="mt-1 text-[11px] text-crit whitespace-pre-wrap break-words">{job.lastError}</pre>
                            </div>
                        )}
                        <FieldHint className="mt-3">
                            The cron expression and timeout are changed here: switch to <strong>Edit</strong> above.
                            The cron expression is evaluated in UTC; the schedule and run times show in your time zone, with UTC on hover.
                            A change is saved to config.yaml and takes effect on the scheduler&apos;s next poll.
                        </FieldHint>
                    </DetailSection>
                    ),
                    form: (
                    <DetailSection title="Edit Job">
                        <div className="space-y-4 max-w-lg">
                            <div>
                                <label className={labelCls}>Cron Expression</label>
                                <input type="text" value={cron} onChange={(e) => setCron(e.target.value)} placeholder="0 */6 * * *" className={`${inputCls} font-mono`} />
                                {!cronShapeOk && cron.length > 0 && <p className="text-[10px] text-crit mt-1">Must be 5 space-separated fields.</p>}
                                {cronShapeOk && editReading && <p className="text-xs text-ink-muted mt-1">{editReading}</p>}
                                <FieldHint>
                                    Five fields, evaluated in UTC: <span className="font-mono">minute hour day-of-month month day-of-week</span>.
                                    Examples: <span className="font-mono">0 2 * * *</span> runs daily at 02:00 UTC;
                                    {' '}<span className="font-mono">*/15 * * * *</span> runs every 15 minutes.
                                    The server validates the expression on save and rejects one it cannot parse; a job whose schedule
                                    is not operator-tunable is refused with a message saying so.
                                </FieldHint>
                            </div>
                            <div>
                                <label className={labelCls}>Timeout (seconds)</label>
                                <input type="text" inputMode="numeric" value={timeout} onChange={(e) => setTimeoutVal(e.target.value.replace(/\D/g, ''))} className={inputCls} />
                                {!timeoutOk && <p className="text-[10px] text-crit mt-1">Timeout must be a positive integer.</p>}
                                <FieldHint>1 to 86400. A run longer than this is canceled and recorded as a failure. Overrides the scheduler&apos;s default timeout for this job only.</FieldHint>
                            </div>
                        </div>
                    </DetailSection>
                    ),
                }),
                dialogs: (<>
                {mode === 'view' && <RefreshWhileViewing onRefresh={() => { load(true); }} />}
                <ConfirmModal
                    isOpen={confirmRun}
                    title="Run Job Now?"
                    message={`Run "${friendly}" now, outside its schedule? It starts at once on this instance, and its result shows here when it finishes.`}
                    confirmLabel="Run"
                    confirmClass="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors"
                    loading={running}
                    onConfirm={doRun}
                    onCancel={() => setConfirmRun(false)}
                />

                <ConfirmModal
                    isOpen={confirmDisable}
                    title={`Disable ${friendly}?`}
                    message={<>
                        {friendly} (<span className="font-mono">{job.name}</span>) will stop running on its schedule
                        ({scheduleText(job.cronExpression, { at: parseUtc(job.nextRunUtc) })?.text ?? job.cronExpression}) until someone enables it again.
                        Nothing else will notice; whatever this job does simply stops happening.
                        {info.disableNote && <> {info.disableNote}</>}
                    </>}
                    confirmLabel="Disable"
                    confirmClass="px-4 py-2 text-sm bg-warn text-on-accent rounded hover:bg-warn-hover transition-colors"
                    loading={toggling}
                    onConfirm={toggle}
                    onCancel={() => setConfirmDisable(false)}
                />
                </>),
            })}
        </DetailPage>
    );
};

export default SchedulerJobDetail;
