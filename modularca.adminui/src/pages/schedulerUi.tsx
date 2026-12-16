import React from 'react';
import { Link } from 'react-router-dom';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import type { SchedulerJob } from '../api/scheduler';
import { readCron } from './cronReading';
import { schedulerJobInfo } from './schedulerJobCatalog';
import { formatLocal, formatRelative, formatUtc } from './schedulesModel';

/** Shown in place of a next run for a disabled job. */
export const NO_RUN = '–';

export const JobResultBadge: React.FC<{ result: SchedulerJob['lastResult'] }> = ({ result }) => {
    if (result === 'success') return <StatusBadge status="active" label="success" />;
    if (result === 'failed') return <StatusBadge status="revoked" label="failed" />;
    if (result === 'cancelled') return <StatusBadge status="held" label="canceled" />;
    if (result === 'skipped') return <StatusBadge status="disabled" label="skipped" />;
    return <StatusBadge status="disabled" label="never run" />;
};

/// <summary>A run time in the browser's zone, the relative time beside it, and UTC in the hover title.</summary>
export const RunTime: React.FC<{ iso: string | null | undefined; now: number; withYear?: boolean; className?: string }> = ({ iso, now, withYear, className = '' }) => {
    if (!iso) return <span className={`text-xs text-ink-muted ${className}`} title="Never">{NO_RUN}</span>;
    const relative = formatRelative(iso, now);
    return (
        <span className={`text-xs text-ink ${className}`} title={`${formatUtc(iso)}${relative ? ` (${relative})` : ''}`}>
            {formatLocal(iso, { withYear })}
            {relative && <span className="text-ink-muted"> · {relative}</span>}
        </span>
    );
};

/// <summary>The raw cron expression with its plain reading beside it when the reader knows the shape.</summary>
export const CronText: React.FC<{ expression: string | null | undefined; className?: string }> = ({ expression, className = '' }) => {
    if (!expression) return <span className="text-xs text-ink-muted">{NO_RUN}</span>;
    const reading = readCron(expression);
    return (
        <span className={`inline-flex items-baseline gap-2 min-w-0 ${className}`}>
            <span className="data-mono text-ink">{expression}</span>
            {reading && <span className="text-xs text-ink-muted truncate">{reading}</span>}
        </span>
    );
};

/// <summary>The job's friendly name with its internal name small beside it.</summary>
export const JobName: React.FC<{ name: string }> = ({ name }) => {
    const { friendlyName } = schedulerJobInfo(name);
    return (
        <span className="inline-flex items-baseline gap-2 min-w-0">
            <span className="text-ink truncate">{friendlyName}</span>
            {friendlyName !== name && <span className="text-[11px] data-mono text-ink-muted truncate">{name}</span>}
        </span>
    );
};

/// <summary>The job's description and its related page, or nothing for a job the catalog does not know.</summary>
export const JobDescription: React.FC<{ name: string; className?: string }> = ({ name, className = '' }) => {
    const { description, link } = schedulerJobInfo(name);
    if (!description) return null;
    return (
        <span className={className}>
            {description}
            {link && <> <Link to={link.to} className="underline hover:text-ink whitespace-nowrap">{link.label} →</Link></>}
        </span>
    );
};
