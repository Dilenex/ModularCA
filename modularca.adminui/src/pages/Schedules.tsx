import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { recordTableProps } from '../components/RecordDrawer';
import type { RecordDescriptor } from '@shared/records';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { InlineNotice } from '@shared/components/InlineNotice';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import {
    type CrlScheduleEntry,
    type LdapPublisherEntry,
    type SchedulerConfigUpdate,
    type SchedulerHealth,
    type SchedulerJob,
    type SchedulerSchedules,
    getSchedulerHealth,
    getSchedulerJobs,
    getSchedulerSchedules,
    runCrlSchedule,
    runLdapSchedule,
    runSchedulerJob,
    setSchedulerJobEnabled,
    updateSchedulerConfig,
} from '../api/scheduler';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { useVisibleInterval } from '../hooks/useVisibleInterval';
import { scheduleText } from './cronReading';
import { CONTINUOUS_JOBS, followsNote, schedulerJobInfo } from './schedulerJobCatalog';
import { CronText, JobDescription, JobName, JobResultBadge, NO_RUN, OverdueBadge, RunTime } from './schedulerUi';
import {
    SCHEDULES_REFRESH_MS,
    type SchedulerConfigForm,
    type SchedulesTab,
    formatUtc,
    mergeConfigForm,
    parseUtc,
    sameConfigForm,
    schedulerStatus,
    schedulerStatusText,
    schedulesTab,
} from './schedulesModel';
import { schedulesJobsCards, schedulesSettingsCards, schedulesBlockSets } from './schedulesLayout';
import { CardLayout } from '@shared/components/CardLayout';

const MISSED_RUN_HINT = 'SkipMissed forgets runs missed while the service was down. RunOnce catches up with a single run. RunAll replays every missed occurrence, one each poll; after a week-long outage a five-minute job runs back to back for about 17 hours.';
const LEASE_TTL_HINT = 'How long one instance holds the right to run jobs before another may take over. Shorter means faster failover and a higher risk of two instances running the same job.';

const cardClass = 'bg-raised border border-line rounded-lg';
const primaryButton = 'px-4 py-2 text-sm bg-accent hover:bg-accent-hover text-on-accent rounded transition-colors disabled:opacity-50';

const jobPath = (name: string) => `/schedules/jobs/${encodeURIComponent(name)}`;

// ---------------------------------------------------------------------------
// Scheduler status and coordination
// ---------------------------------------------------------------------------

const SchedulerStatusLine: React.FC<{ health: SchedulerHealth | null; now: number }> = ({ health, now }) => {
    if (!health) return null;
    const line = schedulerStatusText(schedulerStatus(health.leaseHolder, health.pollIntervalSeconds, now), now);
    if (line.tone === 'warn') return <InlineNotice severity="warning" notice={line.text} />;
    return (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1" role="status">
            <span className="inline-block w-2.5 h-2.5 rounded-full bg-ok" aria-hidden="true" />
            <span className="text-sm text-ink">{line.text}</span>
            {line.detail && <span className="text-xs text-ink-muted">{line.detail}</span>}
        </div>
    );
};

const Coordination: React.FC<{ health: SchedulerHealth | null; now: number }> = ({ health, now }) => {
    const lease = health?.leaseHolder ?? null;
    return (
        <details className="text-sm">
            <summary className="cursor-pointer text-ink-muted hover:text-ink">Coordination</summary>
            <div className={`${cardClass} mt-2 p-4`}>
                {lease ? (<>
                    <DetailField label="Lease Holder" value={lease.instanceId} mono />
                    <DetailField label="Last Renewed" value={<RunTime iso={lease.acquiredAtUtc} now={now} withYear />} />
                    <DetailField label="Lease Expires" value={<RunTime iso={lease.expiresAtUtc} now={now} withYear />} />
                </>) : (
                    <p className="text-ink-muted">No instance holds the scheduler lease.</p>
                )}
                <FieldHint className="mt-2">
                    One instance at a time holds the scheduler lease and runs the jobs. It renews the lease on every poll;
                    once the lease expires, any instance may take it over.
                </FieldHint>
            </div>
        </details>
    );
};

// ---------------------------------------------------------------------------
// System Jobs
// ---------------------------------------------------------------------------

interface SystemJobsSectionProps {
    jobs: SchedulerJob[];
    health: SchedulerHealth | null;
    loading: boolean;
    now: number;
    onChanged: () => void;
}

const SystemJobsSection: React.FC<SystemJobsSectionProps> = ({ jobs, health, loading, now, onChanged }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [confirmRunJob, setConfirmRunJob] = useState<SchedulerJob | null>(null);
    const [running, setRunning] = useState<string | null>(null);
    // Disabling a job (the nightly backup, auto-renewal) silently stops something the operator
    // relies on, so it is confirmed by name. Enabling and "Run now" carry no such cost.
    const [confirmDisableJob, setConfirmDisableJob] = useState<SchedulerJob | null>(null);
    const [toggling, setToggling] = useState(false);

    const alertThreshold = health?.consecutiveFailureAlertThreshold ?? Number.MAX_SAFE_INTEGER;
    const friendly = (j: SchedulerJob) => schedulerJobInfo(j.name).friendlyName;

    const handleRun = async (job: SchedulerJob) => {
        setRunning(job.name);
        try {
            await runSchedulerJob(job.name, requireStepUp);
            showToast('success', `Triggered ${friendly(job)}`);
            onChanged();
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') return;
            showToast('error', err?.message || 'Failed to trigger job');
        } finally {
            setRunning(null);
            setConfirmRunJob(null);
        }
    };

    const handleToggleFlag = async (job: SchedulerJob) => {
        if (CONTINUOUS_JOBS.has(job.name)) {
            showToast('error', `${friendly(job)} is a continuous job and cannot be disabled.`);
            return;
        }
        setToggling(true);
        try {
            await setSchedulerJobEnabled(job.name, !job.enabled, requireStepUp);
            showToast('success', `${friendly(job)} ${job.enabled ? 'disabled' : 'enabled'}`);
            onChanged();
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') return;
            showToast('error', err?.message || 'Failed to toggle job');
        } finally {
            setToggling(false);
            setConfirmDisableJob(null);
        }
    };

    /** Enable applies at once; Disable goes through the confirmation modal first. */
    const requestToggle = (job: SchedulerJob) => {
        if (job.enabled) setConfirmDisableJob(job);
        else handleToggleFlag(job);
    };

    const record: RecordDescriptor<SchedulerJob> = {
        kind: 'scheduler-job',
        key: (j) => j.name,
        title: (j) => friendly(j),
        status: (j) => ({ label: j.enabled ? 'Enabled' : 'Disabled', tone: j.enabled ? 'ok' : 'neutral' }),
        columns: [
            {
                key: 'name', header: 'Job', defaultWidth: 280, minWidth: 160, sortable: true,
                sortValue: (j) => friendly(j), exportValue: (j) => j.name,
                headerTitle: 'The internal name beside it is the one logs and config.yaml use',
                render: (j) => <JobName name={j.name} />,
            },
            {
                key: 'status', header: 'Status', defaultWidth: 170, truncate: false, sortable: true,
                sortValue: (j) => (j.overdueSinceUtc ? 2 : j.enabled ? 1 : 0),
                exportValue: (j) => (j.enabled ? (j.overdueSinceUtc ? 'enabled, overdue' : 'enabled') : 'disabled'),
                render: (j) => (
                    <span className="inline-flex items-center gap-1">
                        <StatusBadge status={j.enabled ? 'enabled' : 'disabled'} />
                        <OverdueBadge overdueSinceUtc={j.overdueSinceUtc} />
                    </span>
                ),
            },
            {
                key: 'cron', header: 'Schedule', defaultWidth: 280,
                headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression, which is evaluated in UTC. Edit it on the job page.',
                exportValue: (j) => j.cronExpression,
                render: (j) => {
                    const text = scheduleText(j.cronExpression, { at: parseUtc(j.nextRunUtc) });
                    const follows = followsNote(j.name, jobs);
                    return (
                        <Link to={jobPath(j.name)} onClick={(e) => e.stopPropagation()}
                            title={text ? `${text.title}. Edit it on the job page.` : 'Edit this schedule on the job page'}
                            className={`${text?.raw ? 'data-mono ' : ''}text-ink truncate underline decoration-dotted hover:decoration-solid`}>
                            {text?.text ?? NO_RUN}{follows ? `, ${follows}` : ''}
                        </Link>
                    );
                },
            },
            { key: 'lastRun', header: 'Last Run', dateTime: true, defaultWidth: 230, sortable: true, sortValue: (j) => parseUtc(j.lastRunUtc), headerTitle: 'When this job last ran, in your time zone. Hover for UTC.', exportValue: (j) => formatUtc(j.lastRunUtc), render: (j) => <RunTime iso={j.lastRunUtc} now={now} /> },
            {
                key: 'nextRun', header: 'Next Run', dateTime: true, defaultWidth: 230, sortable: true,
                sortValue: (j) => (j.enabled ? parseUtc(j.nextRunUtc) : null),
                headerTitle: 'Next scheduled run, in your time zone. Hover for UTC.',
                exportValue: (j) => (j.enabled ? formatUtc(j.nextRunUtc) : ''),
                render: (j) => (j.enabled
                    ? <RunTime iso={j.nextRunUtc} now={now} />
                    : <span className="text-xs text-ink-muted" title="Disabled: no run is scheduled">{NO_RUN}</span>),
            },
            {
                key: 'lastResult', header: 'Last Run Result', defaultWidth: 170, minWidth: 120, truncate: false, sortable: true, exportValue: (j) => j.lastResult ?? 'never run',
                render: (j) => (
                    <div className="min-w-0">
                        <JobResultBadge result={j.lastResult} />
                        {j.lastError && <div className="text-[10px] text-crit truncate mt-0.5" title={j.lastError}>{j.lastError}</div>}
                    </div>
                ),
            },
            {
                key: 'failures', header: 'Failures', defaultWidth: 110, sortable: true, sortValue: (j) => j.consecutiveFailureCount, exportValue: (j) => j.consecutiveFailureCount,
                render: (j) => {
                    const over = j.consecutiveFailureCount >= alertThreshold;
                    return (
                        <span className={`inline-block px-2 py-0.5 text-xs rounded border ${over
                            ? 'bg-crit-soft text-crit border-crit/40'
                            : 'bg-sunken text-ink border-line-strong'}`}>
                            {j.consecutiveFailureCount}
                        </span>
                    );
                },
            },
            { key: 'timeout', header: 'Timeout', defaultWidth: 90, exportValue: (j) => j.timeoutSeconds, render: (j) => <span className="text-xs text-ink">{j.timeoutSeconds}s</span> },
        ],
        sections: [
            { fields: [
                { label: 'What It Does', value: (j) => (schedulerJobInfo(j.name).description ? <JobDescription name={j.name} /> : null) },
                { label: 'Internal Name', value: (j) => j.name, mono: true },
                { label: 'Schedule', value: (j) => <CronText expression={j.cronExpression} at={j.nextRunUtc} suffix={followsNote(j.name, jobs)} /> },
                { label: 'Cron Expression', value: (j) => j.cronExpression || null, mono: true },
                { label: 'Timeout', value: (j) => `${j.timeoutSeconds}s` },
                { label: 'Edit', value: (j) => <Link to={jobPath(j.name)} className="text-xs underline hover:text-ink">Change the cron expression or timeout on the job page</Link> },
            ] },
            { title: 'Runs', fields: [
                { label: 'Last Run', value: (j) => (j.lastRunUtc ? <RunTime iso={j.lastRunUtc} now={now} withYear /> : 'Never') },
                { label: 'Last Result', value: (j) => <JobResultBadge result={j.lastResult} /> },
                { label: 'Last Duration', value: (j) => (j.lastDurationMs != null ? `${j.lastDurationMs} ms` : null) },
                { label: 'Next Run', value: (j) => (j.enabled ? <RunTime iso={j.nextRunUtc} now={now} withYear /> : `${NO_RUN} (disabled)`) },
                { label: 'Overdue', value: (j) => (j.overdueSinceUtc ? <OverdueBadge overdueSinceUtc={j.overdueSinceUtc} /> : null) },
                { label: 'Consecutive Failures', value: (j) => String(j.consecutiveFailureCount) },
                { label: 'Last Error', value: (j) => (j.lastError ? <pre className="text-[11px] text-crit whitespace-pre-wrap break-words">{j.lastError}</pre> : null) },
            ] },
        ],
        audit: { tab: 'General', target: (j) => ({ type: 'SchedulerJob', id: j.name }) },
        actions: [
            { label: 'Run now', tone: 'primary', run: (j) => { setConfirmRunJob(j); } },
            { label: 'Enable', enabled: (j) => !CONTINUOUS_JOBS.has(j.name) && !j.enabled, run: (j) => requestToggle(j) },
            { label: 'Disable', enabled: (j) => !CONTINUOUS_JOBS.has(j.name) && j.enabled, run: (j) => requestToggle(j) },
        ],
        page: { path: (j) => jobPath(j.name) },
    };

    // Every scheduler mutation is step-up MFA gated and there's no bulk endpoint, so the
    // mutating actions are single-select (one row → one prompt) rather than looping.
    const bulkActions: DataTableBulkAction<SchedulerJob>[] = [
        { label: 'Run Now', single: true, variant: 'primary', onClick: (rows) => setConfirmRunJob(rows[0]) },
        { label: 'Enable', single: true, enabledFor: (j) => !CONTINUOUS_JOBS.has(j.name) && !j.enabled, onClick: (rows) => requestToggle(rows[0]) },
        { label: 'Disable', single: true, enabledFor: (j) => !CONTINUOUS_JOBS.has(j.name) && j.enabled, onClick: (rows) => requestToggle(rows[0]) },
    ];

    const disableNote = confirmDisableJob ? schedulerJobInfo(confirmDisableJob.name).disableNote : undefined;

    return (
        <section>
            <DataTable<SchedulerJob>
                width="full"
                tableId="scheduler-jobs"
                title="System Jobs"
                rows={jobs}
                loading={loading}
                empty="No system jobs registered."
                {...recordTableProps(record)}
                selectable
                bulkActions={bulkActions}
                exportFileName="scheduler-jobs"
            />

            <ConfirmModal
                isOpen={!!confirmRunJob}
                title="Run Job Now?"
                message={confirmRunJob ? `Run "${friendly(confirmRunJob)}" now, outside its schedule? It starts at once on this instance, and its result shows here when it finishes.` : ''}
                confirmLabel="Run"
                confirmClass="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors"
                loading={!!running}
                onConfirm={() => confirmRunJob && handleRun(confirmRunJob)}
                onCancel={() => setConfirmRunJob(null)}
            />

            <ConfirmModal
                isOpen={!!confirmDisableJob}
                title={confirmDisableJob ? `Disable ${friendly(confirmDisableJob)}?` : 'Disable job?'}
                message={confirmDisableJob ? (
                    <>
                        {friendly(confirmDisableJob)} (<span className="font-mono">{confirmDisableJob.name}</span>) will stop running on its schedule
                        ({scheduleText(confirmDisableJob.cronExpression, { at: parseUtc(confirmDisableJob.nextRunUtc) })?.text ?? confirmDisableJob.cronExpression}) until someone enables it again.
                        Nothing else will notice; whatever this job does simply stops happening.
                        {disableNote && <> {disableNote}</>}
                    </>
                ) : ''}
                confirmLabel="Disable"
                confirmClass="px-4 py-2 text-sm bg-warn text-on-accent rounded hover:bg-warn-hover transition-colors"
                loading={toggling}
                onConfirm={() => confirmDisableJob && handleToggleFlag(confirmDisableJob)}
                onCancel={() => setConfirmDisableJob(null)}
            />
        </section>
    );
};

// ---------------------------------------------------------------------------
// CRL Schedules and LDAP Publishers (one flat table each with a CA column)
// ---------------------------------------------------------------------------

function ldapFlags(l: LdapPublisherEntry): string {
    return [
        l.publishCACert ? 'CA' : null,
        l.publishCRL ? 'CRL' : null,
        l.publishDelta ? 'Δ' : null,
        l.publishUserCerts ? 'Users' : null,
    ].filter(Boolean).join(', ');
}

const CrlDrawer: React.FC<{ entry: CrlScheduleEntry; now: number }> = ({ entry, now }) => (
    <div className="text-sm">
        <DetailField label="CA" value={entry.caLabel || 'Unknown CA'} />
        <DetailField label="Name" value={entry.name} />
        <DetailField label="Status" value={entry.enabled ? 'Enabled' : 'Disabled'} />
        <DetailField label="Update Interval" value={<CronText expression={entry.updateInterval} at={entry.nextUpdateUtc} />} />
        <DetailField label="Delta Interval" value={entry.deltaInterval ? <CronText expression={entry.deltaInterval} at={entry.nextDeltaRunUtc} /> : ''} />
        <DetailField label="Is Delta" value={entry.isDelta ? 'Yes' : 'No'} />
        <DetailField label="Last Generated" value={<RunTime iso={entry.lastGenerated || entry.lastUpdatedUtc} now={now} withYear />} />
        <DetailField label="Next Update" value={<RunTime iso={entry.nextUpdateUtc} now={now} withYear />} />
        {entry.lastCrlNumber != null && <DetailField label="Last CRL Number" value={String(entry.lastCrlNumber)} />}
        <p className="text-[11px] text-ink-muted pt-3">Edit CRL schedules on the Distribution page.</p>
    </div>
);

const LdapDrawer: React.FC<{ entry: LdapPublisherEntry; now: number }> = ({ entry, now }) => (
    <div className="text-sm">
        <DetailField label="CA" value={entry.caLabel || 'Unknown CA'} />
        <DetailField label="Host" value={`${entry.host}:${entry.port}`} mono />
        <DetailField label="Base DN" value={entry.baseDn} mono />
        <DetailField label="Status" value={entry.enabled ? 'Enabled' : 'Disabled'} />
        <DetailField label="Update Interval" value={<CronText expression={entry.updateInterval} at={entry.nextUpdateUtc} />} />
        <DetailField label="Publishes" value={ldapFlags(entry) || 'None'} />
        <DetailField label="Last Updated" value={<RunTime iso={entry.lastUpdatedUtc} now={now} withYear />} />
        <DetailField label="Next Update" value={<RunTime iso={entry.nextUpdateUtc} now={now} withYear />} />
        <p className="text-[11px] text-ink-muted pt-3">Edit LDAP publishers on the Distribution page.</p>
    </div>
);

interface SchedulesSectionProps {
    /** The table this card shows: CRL Schedules or LDAP Publishers. */
    table: 'crl' | 'ldap';
    schedules: SchedulerSchedules | null;
    loading: boolean;
    now: number;
    onChanged: () => void;
}

/** One of the two flat schedule tables, as its own card. */
const SchedulesSection: React.FC<SchedulesSectionProps> = ({ table, schedules, loading, now, onChanged }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const navigate = useNavigate();

    const crl = schedules?.crl ?? [];
    const ldap = schedules?.ldap ?? [];

    const handleRunCrl = async (entry: CrlScheduleEntry) => {
        try {
            await runCrlSchedule(entry.taskId, requireStepUp);
            showToast('success', `Triggered CRL "${entry.name}"`);
            onChanged();
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') return;
            showToast('error', err?.message || 'Failed to trigger CRL run');
        }
    };

    const handleRunLdap = async (entry: LdapPublisherEntry) => {
        try {
            await runLdapSchedule(entry.id, requireStepUp);
            showToast('success', `Triggered LDAP publish (${entry.host})`);
            onChanged();
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') return;
            showToast('error', err?.message || 'Failed to trigger LDAP publish');
        }
    };

    const crlColumns: DataTableColumn<CrlScheduleEntry>[] = [
        { key: 'ca', header: 'CA', defaultWidth: 160, minWidth: 120, truncate: false, exportValue: (c) => c.caLabel, render: (c) => <span className="text-ink truncate">{c.caLabel || 'Unknown CA'}</span> },
        { key: 'name', header: 'Name', defaultWidth: 300, exportValue: (c) => c.name, render: (c) => <span className="text-ink truncate">{c.name}</span> },
        { key: 'update', header: 'Update', defaultWidth: 220, headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression.', exportValue: (c) => c.updateInterval, render: (c) => <CronText expression={c.updateInterval} at={c.nextUpdateUtc} className="truncate" /> },
        { key: 'delta', header: 'Delta', defaultWidth: 200, headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression.', exportValue: (c) => c.deltaInterval || '', render: (c) => (c.deltaInterval ? <CronText expression={c.deltaInterval} at={c.nextDeltaRunUtc} className="truncate" /> : <span className="text-ink-muted">-</span>) },
        { key: 'last', header: 'Last', dateTime: true, defaultWidth: 220, exportValue: (c) => formatUtc(c.lastGenerated || c.lastUpdatedUtc), render: (c) => <RunTime iso={c.lastGenerated || c.lastUpdatedUtc} now={now} /> },
        { key: 'next', header: 'Next', defaultWidth: 220, exportValue: (c) => formatUtc(c.nextUpdateUtc), render: (c) => <RunTime iso={c.nextUpdateUtc} now={now} /> },
        { key: 'status', header: 'Status', defaultWidth: 100, truncate: false, exportValue: (c) => (c.enabled ? 'enabled' : 'disabled'), render: (c) => <StatusBadge status={c.enabled ? 'enabled' : 'disabled'} /> },
    ];

    const crlBulk: DataTableBulkAction<CrlScheduleEntry>[] = [
        { label: 'Run Now', single: true, variant: 'primary', onClick: (rows) => handleRunCrl(rows[0]) },
        { label: 'Edit on Distribution →', single: true, onClick: () => navigate('/distribution?tab=crl') },
    ];

    const ldapColumns: DataTableColumn<LdapPublisherEntry>[] = [
        { key: 'ca', header: 'CA', defaultWidth: 150, minWidth: 120, truncate: false, exportValue: (l) => l.caLabel, render: (l) => <span className="text-ink truncate">{l.caLabel || 'Unknown CA'}</span> },
        { key: 'host', header: 'Host', defaultWidth: 170, exportValue: (l) => `${l.host}:${l.port}`, render: (l) => <span className="text-ink truncate">{l.host}:{l.port}</span> },
        { key: 'baseDn', header: 'Base DN', defaultWidth: 240, exportValue: (l) => l.baseDn, render: (l) => <span className="data-mono text-ink truncate">{l.baseDn}</span> },
        { key: 'update', header: 'Update', defaultWidth: 220, headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression.', exportValue: (l) => l.updateInterval, render: (l) => <CronText expression={l.updateInterval} at={l.nextUpdateUtc} className="truncate" /> },
        { key: 'last', header: 'Last', dateTime: true, defaultWidth: 220, exportValue: (l) => formatUtc(l.lastUpdatedUtc), render: (l) => <RunTime iso={l.lastUpdatedUtc} now={now} /> },
        { key: 'next', header: 'Next', defaultWidth: 220, exportValue: (l) => formatUtc(l.nextUpdateUtc), render: (l) => <RunTime iso={l.nextUpdateUtc} now={now} /> },
        { key: 'publishes', header: 'Publishes', defaultWidth: 120, exportValue: (l) => ldapFlags(l), render: (l) => <span className="text-xs text-ink">{ldapFlags(l) || '-'}</span> },
        { key: 'status', header: 'Status', defaultWidth: 100, truncate: false, exportValue: (l) => (l.enabled ? 'enabled' : 'disabled'), render: (l) => <StatusBadge status={l.enabled ? 'enabled' : 'disabled'} /> },
    ];

    const ldapBulk: DataTableBulkAction<LdapPublisherEntry>[] = [
        { label: 'Run Now', single: true, variant: 'primary', onClick: (rows) => handleRunLdap(rows[0]) },
        { label: 'Edit on Distribution →', single: true, onClick: (rows) => navigate(`/distribution?tab=ldap${rows[0].certificateAuthorityId ? `&caId=${rows[0].certificateAuthorityId}` : ''}`) },
    ];

    return table === 'crl' ? (
        <section>
            <DataTable<CrlScheduleEntry>
                width="full"
                tableId="crl-schedules"
                title="CRL Schedules"
                rows={crl}
                rowKey={(c) => c.taskId}
                loading={loading && !schedules}
                empty="No CRL schedules configured."
                columns={crlColumns}
                selectable
                bulkActions={crlBulk}
                exportFileName="crl-schedules"
                renderDrawer={(c) => <CrlDrawer entry={c} now={now} />}
                drawerTitle={(c) => c.name}
            />
        </section>
    ) : (
        <section>
            <DataTable<LdapPublisherEntry>
                width="full"
                tableId="ldap-publishers"
                title="LDAP Publishers"
                rows={ldap}
                rowKey={(l) => l.id}
                loading={loading && !schedules}
                empty="No LDAP publishers configured."
                columns={ldapColumns}
                selectable
                bulkActions={ldapBulk}
                exportFileName="ldap-publishers"
                renderDrawer={(l) => <LdapDrawer entry={l} now={now} />}
                drawerTitle={(l) => `${l.host}:${l.port}`}
            />
        </section>
    );
};

// ---------------------------------------------------------------------------
// Settings tab
// ---------------------------------------------------------------------------

const MISSED_RUN_POLICIES = ['SkipMissed', 'RunOnce', 'RunAll'];

/// <summary>
/// The four scheduler settings an operator may change. A re-fetch updates an untouched form and
/// leaves unsaved edits alone (mergeConfigForm).
/// </summary>
const SchedulerConfigSection: React.FC<{ health: SchedulerHealth | null; onChanged: () => void }> = ({ health, onChanged }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [form, setForm] = useState<SchedulerConfigForm | null>(null);
    const serverRef = useRef<SchedulerConfigForm | null>(null);
    const [saving, setSaving] = useState(false);

    const leaseTtlSeconds = health?.leaseTtlSeconds;
    const missedRunPolicy = health?.missedRunPolicy;
    const defaultJobTimeoutSeconds = health?.defaultJobTimeoutSeconds;
    const consecutiveFailureAlertThreshold = health?.consecutiveFailureAlertThreshold;
    const serverForm = useMemo<SchedulerConfigForm | null>(() => (leaseTtlSeconds === undefined ? null : {
        leaseTtl: String(leaseTtlSeconds ?? ''),
        policy: missedRunPolicy || 'SkipMissed',
        defaultTimeout: String(defaultJobTimeoutSeconds ?? ''),
        alertThreshold: String(consecutiveFailureAlertThreshold ?? ''),
    }), [leaseTtlSeconds, missedRunPolicy, defaultJobTimeoutSeconds, consecutiveFailureAlertThreshold]);

    useEffect(() => {
        if (!serverForm) return;
        const previous = serverRef.current;
        serverRef.current = serverForm;
        setForm((current) => mergeConfigForm(current, previous, serverForm));
    }, [serverForm]);

    const values = form ?? { leaseTtl: '', policy: 'SkipMissed', defaultTimeout: '', alertThreshold: '' };
    const set = (patch: Partial<SchedulerConfigForm>) => setForm({ ...values, ...patch });

    const leaseTtlNum = parseInt(values.leaseTtl, 10);
    const timeoutNum = parseInt(values.defaultTimeout, 10);
    const thresholdNum = parseInt(values.alertThreshold, 10);
    const leaseTtlOk = Number.isFinite(leaseTtlNum) && leaseTtlNum >= 15;
    const timeoutOk = Number.isFinite(timeoutNum) && timeoutNum > 0 && timeoutNum <= 86_400;
    const thresholdOk = Number.isFinite(thresholdNum) && thresholdNum >= 1;
    const dirty = !!form && !!serverForm && !sameConfigForm(form, serverForm);
    const canSave = dirty && leaseTtlOk && timeoutOk && thresholdOk && !saving;

    const handleSave = async () => {
        setSaving(true);
        const body: SchedulerConfigUpdate = {
            leaseTtlSeconds: leaseTtlNum,
            missedRunPolicy: values.policy,
            defaultJobTimeoutSeconds: timeoutNum,
            consecutiveFailureAlertThreshold: thresholdNum,
        };
        try {
            await updateSchedulerConfig(body, requireStepUp);
            showToast('success', 'Scheduler settings saved');
            onChanged();
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') return;
            showToast('error', err?.message || 'Failed to save the scheduler settings');
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className={`${cardClass} p-4 space-y-4`}>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                    <label className={labelClass}>Lease TTL (seconds, min 15)</label>
                    <input type="text" inputMode="numeric" value={values.leaseTtl}
                        onChange={(e) => set({ leaseTtl: e.target.value.replace(/\D/g, '') })} className={inputClass} />
                    {form && !leaseTtlOk && <p className="text-[10px] text-crit mt-1">Must be at least 15 seconds.</p>}
                    <FieldHint>{LEASE_TTL_HINT}</FieldHint>
                </div>
                <div>
                    <label className={labelClass}>Missed-Run Policy</label>
                    <select value={values.policy} onChange={(e) => set({ policy: e.target.value })} className={inputClass}>
                        {MISSED_RUN_POLICIES.map((p) => <option key={p} value={p}>{p}</option>)}
                    </select>
                    <FieldHint tone={values.policy === 'RunAll' ? 'warn' : 'muted'}>{MISSED_RUN_HINT}</FieldHint>
                </div>
                <div>
                    <label className={labelClass}>Default Job Timeout (seconds)</label>
                    <input type="text" inputMode="numeric" value={values.defaultTimeout}
                        onChange={(e) => set({ defaultTimeout: e.target.value.replace(/\D/g, '') })} className={inputClass} />
                    {form && !timeoutOk && <p className="text-[10px] text-crit mt-1">Must be from 1 to 86400.</p>}
                    <FieldHint>A run longer than this is canceled and counted as a failure. Applies to jobs without their own timeout; a per-job timeout set on the job page takes precedence.</FieldHint>
                </div>
                <div>
                    <label className={labelClass}>Consecutive Failure Alert Threshold</label>
                    <input type="text" inputMode="numeric" value={values.alertThreshold}
                        onChange={(e) => set({ alertThreshold: e.target.value.replace(/\D/g, '') })} className={inputClass} />
                    {form && !thresholdOk && <p className="text-[10px] text-crit mt-1">Must be at least 1.</p>}
                    <FieldHint>Failures in a row by one job before its SchedulerJobFailed alert is raised from Warning to Critical. The Failures column turns red at this count.</FieldHint>
                </div>
            </div>

            <div className="flex justify-end">
                <button onClick={handleSave} disabled={!canSave} className={primaryButton}
                    title={dirty ? undefined : 'No unsaved changes'}>
                    {saving ? 'Saving...' : 'Save'}
                </button>
            </div>
        </div>
    );
};

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

const TABS: { key: SchedulesTab; label: string }[] = [
    { key: 'jobs', label: 'Jobs' },
    { key: 'settings', label: 'Settings' },
];

/// <summary>
/// The Schedules page: a Jobs tab (status, system jobs, CRL schedules, LDAP publishers) and a
/// Settings tab (the scheduler's own settings), with the tab in `?tab=`. Its data is loaded again
/// every 30 seconds while the browser tab is visible.
/// </summary>
const Schedules: React.FC = () => {
    const { showToast } = useToast();
    const [searchParams, setSearchParams] = useSearchParams();
    const [tab, setTab] = useState<SchedulesTab>(schedulesTab(searchParams.get('tab')));
    const [health, setHealth] = useState<SchedulerHealth | null>(null);
    const [jobs, setJobs] = useState<SchedulerJob[]>([]);
    const [schedules, setSchedules] = useState<SchedulerSchedules | null>(null);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [now, setNow] = useState<number>(Date.now());
    const latest = useRef(0);

    const selectTab = (t: SchedulesTab) => {
        setTab(t);
        const next = new URLSearchParams(searchParams);
        next.set('tab', t);
        setSearchParams(next, { replace: true });
    };

    /** A background reload keeps the rows on screen and reports a failure only in the banner. */
    const reload = useCallback(async (background = false) => {
        const seq = ++latest.current;
        if (!background) setRefreshing(true);
        try {
            const [h, j, s] = await Promise.all([
                getSchedulerHealth(),
                getSchedulerJobs(),
                getSchedulerSchedules(),
            ]);
            if (seq !== latest.current) return;
            setHealth(h);
            setJobs(j);
            setSchedules(s);
            setError(null);
            setNow(Date.now());
        } catch (err: any) {
            if (seq !== latest.current) return;
            setError(err?.message || 'Failed to load scheduler data');
            if (!background) showToast('error', err?.message || 'Failed to load scheduler data');
        } finally {
            if (seq === latest.current) {
                setLoading(false);
                setRefreshing(false);
            }
        }
    }, [showToast]);

    useEffect(() => {
        reload();
    }, [reload]);

    useVisibleInterval(() => { reload(true); }, SCHEDULES_REFRESH_MS);
    useVisibleInterval(() => setNow(Date.now()), 1000);

    const header = (extra?: React.ReactNode) => (<>
        <div className="flex items-center justify-between">
            <h1 className="text-xl font-semibold text-ink">Schedules</h1>
            <button onClick={() => reload()} disabled={loading || refreshing}
                title="The page also reloads every 30 seconds while it is open"
                className="px-3 py-1.5 text-xs bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">
                {loading || refreshing ? 'Loading...' : 'Refresh'}
            </button>
        </div>

        {error && <InlineNotice severity="error" notice={error} />}

        <div className="tab-strip">
            {TABS.map((t) => (
                <button key={t.key} onClick={() => selectTab(t.key)}
                    className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${tab === t.key
                        ? 'text-accent-ink border-accent'
                        : 'text-ink-muted border-transparent hover:text-ink'}`}>
                    {t.label}
                </button>
            ))}
        </div>
        {extra}
    </>);

    const jobsNodes: Record<string, React.ReactNode> = {
        jobs: <SystemJobsSection jobs={jobs} health={health} loading={loading} now={now} onChanged={() => reload()} />,
        crl: <SchedulesSection table="crl" schedules={schedules} loading={loading} now={now} onChanged={() => reload()} />,
        ldap: <SchedulesSection table="ldap" schedules={schedules} loading={loading} now={now} onChanged={() => reload()} />,
    };

    return (
        <div className="p-3 sm:p-6">
            {/* Both tabs stay mounted so switching keeps table state and unsaved settings: each is
                its own card layout (schedulesLayout.ts) with the heading and tabs, and the hidden
                one keeps its place until it is shown. */}
            <div hidden={tab !== 'jobs'} className="space-y-6">
                <CardLayout headerClassName="space-y-6" header={header(
                    <div className="space-y-2">
                        <SchedulerStatusLine health={health} now={now} />
                        <Coordination health={health} now={now} />
                    </div>,
                )} blockSets={schedulesBlockSets()} cards={schedulesJobsCards().map((c) => ({ ...c, content: jobsNodes[c.id] }))} />
            </div>
            <div hidden={tab !== 'settings'} className="space-y-6">
                <CardLayout headerClassName="space-y-6" header={header()} blockSets={schedulesBlockSets()}
                    cards={schedulesSettingsCards().map((c) => ({ ...c, content: <SchedulerConfigSection health={health} onChanged={() => reload()} /> }))} />
            </div>
        </div>
    );
};

export default Schedules;
