import React, { useState } from 'react';
import { inputClass, inputClassNarrow, FieldHint } from '@shared/components/forms';
import { DurationHint } from '../profileHelpers';
import { CUSTOM_PERIOD, PERIOD_UNITS, formatPeriod, parsePeriod, withUnit, type PeriodUnit } from './periodUnits';

/**
 * A period entered as a number and a unit (days, weeks, months, years, hours), stored as the ISO
 * 8601 text the server reads. A stored value that is not one whole unit (P1Y6M) opens as
 * "Custom (ISO 8601)" and is kept exactly as it is until changed.
 */
export const PeriodInput: React.FC<{
    id: string;
    value: string;
    onChange: (next: string) => void;
    /** Shown under the field while it is a number and a unit. */
    note?: React.ReactNode;
    placeholder?: string;
    disabled?: boolean;
    'aria-label'?: string;
}> = ({ id, value, onChange, note, placeholder, disabled, 'aria-label': ariaLabel }) => {
    const parsed = parsePeriod(value);
    const [unitPick, setUnitPick] = useState<PeriodUnit>(parsed.kind === 'simple' ? parsed.unit : 'D');
    const [customPick, setCustomPick] = useState(false);
    const custom = customPick || parsed.kind === 'custom';
    const unit = parsed.kind === 'simple' ? parsed.unit : unitPick;

    const pick = (next: string) => {
        if (next === CUSTOM_PERIOD) { setCustomPick(true); return; }
        setCustomPick(false);
        setUnitPick(next as PeriodUnit);
        if (parsed.kind !== 'empty') onChange(withUnit(value, next as PeriodUnit));
    };

    return (
        <div>
            <div className="flex gap-2">
                {custom ? (
                    <input id={id} type="text" value={value} placeholder="e.g. P1Y6M" disabled={disabled} aria-label={ariaLabel}
                        onChange={(e) => onChange(e.target.value)} className={inputClass} aria-describedby={`${id}-hint`} />
                ) : (
                    <input id={id} type="text" inputMode="numeric" value={parsed.kind === 'simple' ? parsed.n : ''} placeholder={placeholder} disabled={disabled} aria-label={ariaLabel}
                        onChange={(e) => onChange(formatPeriod(e.target.value, unit))} className={`${inputClassNarrow} w-28`} aria-describedby={note ? `${id}-hint` : undefined} />
                )}
                <select value={custom ? CUSTOM_PERIOD : unit} onChange={(e) => pick(e.target.value)} disabled={disabled}
                    className={inputClassNarrow} aria-label={`${ariaLabel ?? 'Period'} unit`}>
                    {PERIOD_UNITS.map((u) => <option key={u.unit} value={u.unit}>{u.label}</option>)}
                    <option value={CUSTOM_PERIOD}>Custom (ISO 8601)</option>
                </select>
            </div>
            {custom ? <DurationHint id={`${id}-hint`} value={value} /> : note ? <FieldHint id={`${id}-hint`}>{note}</FieldHint> : null}
        </div>
    );
};

export default PeriodInput;
