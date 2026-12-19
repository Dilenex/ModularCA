/**
 * A date and time as the console writes it, in the reader's time zone: "Dec 18, 2026, 05:37 PM",
 * no seconds. Empty for a missing or unreadable value. A `datetime-local` value
 * ("2026-12-18T17:37") is read as local time, as the control means it.
 */
export function consoleDateTime(value: string | Date | null | undefined): string {
    if (!value) return '';
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
