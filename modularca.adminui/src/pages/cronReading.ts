/// <summary>
/// A plain reading of the five-field cron expressions the scheduler uses (minute hour
/// day-of-month month day-of-week, evaluated in UTC by NCrontab). Only shapes it can state exactly
/// are read; anything else returns null and the page shows the raw expression alone.
/// </summary>

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

function num(field: string, min: number, max: number): number | null {
    if (!/^\d{1,2}$/.test(field)) return null;
    const n = Number(field);
    return n >= min && n <= max ? n : null;
}

/** `*` and `*\/1` both mean every value; `*\/n` returns n, anything else null. */
function step(field: string, max: number): number | null {
    if (field === '*') return 1;
    const m = /^\*\/(\d{1,2})$/.exec(field);
    if (!m) return null;
    const n = Number(m[1]);
    return n >= 1 && n <= max ? n : null;
}

const pad = (n: number) => String(n).padStart(2, '0');
const clock = (h: number, m: number) => `${pad(h)}:${pad(m)} UTC`;

/// <summary>
/// Reads "Every 15 minutes", "Every hour at :05", "Every 6 hours from 00:00 UTC",
/// "Daily at 05:00 UTC", "Weekdays at 05:00 UTC", "Weekly on Monday at 05:00 UTC" and
/// "Monthly on day 1 at 05:00 UTC". Returns null for any other expression.
/// </summary>
export function readCron(expression: string | null | undefined): string | null {
    if (!expression) return null;
    const fields = expression.trim().split(/\s+/);
    if (fields.length !== 5) return null;
    const [minute, hour, dom, month, dow] = fields;
    if (month !== '*') return null;

    const minuteStep = step(minute, 59);
    const hourStep = step(hour, 23);
    const minuteAt = num(minute, 0, 59);
    const hourAt = num(hour, 0, 23);

    if (dom === '*' && dow === '*') {
        if (minuteStep !== null && hour === '*') {
            if (60 % minuteStep !== 0) return null;
            return minuteStep === 1 ? 'Every minute' : `Every ${minuteStep} minutes`;
        }
        if (minuteAt !== null && hourStep === 1) return `Every hour at :${pad(minuteAt)}`;
        if (minuteAt !== null && hourStep !== null) {
            if (24 % hourStep !== 0) return null;
            return `Every ${hourStep} hours from ${clock(0, minuteAt)}`;
        }
        if (minuteAt !== null && hourAt !== null) return `Daily at ${clock(hourAt, minuteAt)}`;
        return null;
    }

    if (minuteAt === null || hourAt === null) return null;

    if (dom === '*') {
        if (dow === '1-5') return `Weekdays at ${clock(hourAt, minuteAt)}`;
        const day = num(dow, 0, 6);
        return day === null ? null : `Weekly on ${WEEKDAYS[day]} at ${clock(hourAt, minuteAt)}`;
    }

    if (dow === '*') {
        const day = num(dom, 1, 28);
        return day === null ? null : `Monthly on day ${day} at ${clock(hourAt, minuteAt)}`;
    }

    return null;
}
