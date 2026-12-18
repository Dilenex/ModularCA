/**
 * An SSH profile's lifetime, stored in whole hours, in words: 8760 reads "1 year", 720 "30 days",
 * 168 "1 week", 36 "36 hours". Whole years, weeks and days are named as such; anything else stays
 * in hours. Empty for no value.
 */
export function hoursText(hours: number | string | null | undefined): string {
    const h = typeof hours === 'string' ? (hours.trim() === '' ? NaN : Number(hours)) : (hours ?? NaN);
    if (!Number.isFinite(h)) return '';
    const n = (count: number, one: string) => `${count} ${count === 1 ? one : `${one}s`}`;
    if (h <= 0 || h % 24 !== 0) return n(h, 'hour');
    const days = h / 24;
    if (days % 365 === 0) return n(days / 365, 'year');
    if (days % 7 === 0) return n(days / 7, 'week');
    return n(days, 'day');
}
