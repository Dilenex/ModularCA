import React from 'react';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { CRL_INTERVAL_PRESETS, OVERLAP_HINT, intervalPreset, overlapText, toTimeSpan } from './crlStatus';
import { CronText } from './schedulerUi';

/**
 * The update interval of a CRL schedule: a named interval, or Custom with a cron expression under
 * it. Used by the create form on CA Distribution and the edit form on the schedule's page.
 */
export const CrlIntervalField: React.FC<{ value: string; onChange: (cron: string) => void; label?: string; allowNone?: boolean }> = ({ value, onChange, label = 'Update interval', allowNone = false }) => {
    const [custom, setCustom] = React.useState(() => value.trim() !== '' && intervalPreset(value) === 'custom');
    const selected = custom ? 'custom' : value.trim() === '' ? '' : intervalPreset(value);
    return (
        <div>
            <label className={labelClass}>{label}</label>
            <select value={selected} onChange={(e) => {
                const next = e.target.value;
                setCustom(next === 'custom');
                if (next !== 'custom') onChange(next);
            }} className={inputClass}>
                {allowNone ? <option value="">None</option> : <option value="" disabled>Choose...</option>}
                {CRL_INTERVAL_PRESETS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
                <option value="custom">Custom (cron)</option>
            </select>
            {custom && (
                <>
                    <input type="text" value={value} onChange={(e) => onChange(e.target.value)} placeholder="0 */6 * * *"
                        aria-label={`${label}, cron expression`} className={`${inputClass} font-mono mt-2`} />
                    {value.trim() && <p className="text-xs text-ink-muted mt-1"><CronText expression={value} hour12 /></p>}
                    <FieldHint>Five fields, evaluated in UTC.</FieldHint>
                </>
            )}
        </div>
    );
};

/** The overlap period: typed as 1h, 30m or hh:mm:ss, and read back in words. */
export const CrlOverlapField: React.FC<{ value: string; onChange: (text: string) => void }> = ({ value, onChange }) => {
    const span = toTimeSpan(value);
    return (
        <div>
            <label className={labelClass}>Overlap</label>
            <input type="text" value={value} onChange={(e) => onChange(e.target.value)} placeholder="e.g. 1h, 30m, 1h30m" className={inputClass} />
            {value.trim() !== '' && (
                span === null
                    ? <FieldHint tone="warn">Not a period: write 1h, 30m, 1h30m, a number of minutes or hh:mm:ss.</FieldHint>
                    : <p className="text-xs text-ink-muted mt-1">{overlapText(span)}</p>
            )}
            <FieldHint>{OVERLAP_HINT}</FieldHint>
        </div>
    );
};
