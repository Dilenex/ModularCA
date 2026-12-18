/**
 * A period as a number and a unit, for the profile forms, over the ISO 8601 text the server
 * stores. Only a single whole unit is shown as number and unit (P90D, P1Y, PT12H, P2W); anything
 * else (P1Y6M, PT1H30M) is kept as it is under "Custom (ISO 8601)", so an existing value survives
 * an edit unchanged. No React here, so it is covered by tests/modularca.web.tests.
 */

export type PeriodUnit = 'H' | 'D' | 'W' | 'M' | 'Y';

export const PERIOD_UNITS: readonly { unit: PeriodUnit; label: string }[] = [
    { unit: 'H', label: 'hours' },
    { unit: 'D', label: 'days' },
    { unit: 'W', label: 'weeks' },
    { unit: 'M', label: 'months' },
    { unit: 'Y', label: 'years' },
];

/** The select value of the custom choice. */
export const CUSTOM_PERIOD = 'custom';

export type ParsedPeriod =
    | { kind: 'empty' }
    | { kind: 'simple'; n: string; unit: PeriodUnit }
    | { kind: 'custom' };

const SIMPLE = /^P(\d+)([DWMY])$/;
const SIMPLE_HOURS = /^PT(\d+)H$/;

/** How a stored period is shown: empty, a number and a unit, or custom text. */
export function parsePeriod(value: string | null | undefined): ParsedPeriod {
    const v = (value ?? '').trim();
    if (!v) return { kind: 'empty' };
    const day = SIMPLE.exec(v);
    if (day) return { kind: 'simple', n: day[1], unit: day[2] as PeriodUnit };
    const hour = SIMPLE_HOURS.exec(v);
    if (hour) return { kind: 'simple', n: hour[1], unit: 'H' };
    return { kind: 'custom' };
}

/** The ISO 8601 text of a number and a unit; empty when the number is. */
export function formatPeriod(n: string, unit: PeriodUnit): string {
    const digits = n.replace(/\D/g, '');
    if (!digits) return '';
    return unit === 'H' ? `PT${digits}H` : `P${digits}${unit}`;
}

/**
 * The value after the unit select changes: a number keeps its number in the new unit. Custom text
 * has no number to keep, so choosing a unit for it starts the field empty; only that choice
 * changes a custom value.
 */
export function withUnit(value: string, unit: PeriodUnit): string {
    const parsed = parsePeriod(value);
    return parsed.kind === 'simple' ? formatPeriod(parsed.n, unit) : '';
}
