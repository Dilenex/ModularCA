import type { ValidityCeilingPreflight } from '@shared/generated';

/**
 * The pure half of the Issue Certificate form's validity pre-flight: turning the server's answer
 * into the sentence shown beside the validity inputs, and into the `max` the date picker is bound
 * to, and the Not After the form fills in from the chosen profiles.
 *
 * Split out of `IssueCertificate.tsx` for the reason `requestProfileRules.ts` is split out of its
 * editor — every decision here is arguable and none of it needs React. Two in particular are worth
 * covering rather than trusting:
 *
 * The first is the local-time conversion. `<input type="datetime-local">` reads and writes LOCAL
 * wall-clock components, and the ceiling arrives from the API as a UTC instant. Seeding one from
 * the other through `toISOString()` is precisely the defect that once shipped in this form's
 * `notBefore`: the field opened pre-filled one UTC offset in the future, and the certificates it
 * produced were invalid to every relying party until that time arrived. A `max` built the same
 * wrong way would be off by the host's offset in whichever direction the host happens to sit —
 * silently permitting an over-long request west of UTC, and silently forbidding a legal one east
 * of it.
 *
 * The second is naming the binding layer. "Max 730 days" on its own sends an operator to whichever
 * screen they guess first, and the wrong guess costs a profile edit, a reload, and the same 730
 * days.
 */

/** What the form renders beside the validity inputs. */
export interface CeilingNotice {
    /** One sentence: the ceiling, the layer that set it, and what the other layers allowed. */
    text: string;
    /**
     * Local wall-clock value for the Not After picker's `max` attribute, also for a ceiling of hours,
     * or '' when the ceiling is not after the start (an already-expired issuing CA), in which case
     * the picker stays unbounded and the server remains the authority.
     */
    maxInputValue: string;
    /**
     * 'warn' when exceeding this ceiling costs the operator the request outright — a space set to
     * refuse. 'info' when it would merely be shortened. Rendering both the same way is wrong in one
     * of the two cases.
     */
    tone: 'info' | 'warn';
}

/**
 * Formats a `Date` as the local wall-clock string `<input type="datetime-local">` expects.
 *
 * Not `toISOString()`. That returns UTC, and this field is read as local time, so the difference
 * is the host's UTC offset applied in the wrong direction.
 */
export function toDatetimeLocalValue(d: Date): string {
    const pad = (v: number) => String(v).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
        + `T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/**
 * Renders an ISO-8601 duration compactly for the "profile allows …" aside — `P3Y` as `3y`,
 * `P18M` as `18mo`, `PT12H` as `12h`.
 *
 * Anything it does not recognise is echoed verbatim rather than guessed at. This string is shown
 * next to a number the operator is about to act on, and a duration rendered wrongly is worse than
 * one rendered as the raw `P…` the profile actually stores.
 */
export function formatIso8601Duration(iso: string | null | undefined): string | null {
    if (!iso) return null;
    const m = /^P(?!$)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?!$)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(iso);
    if (!m) return iso;
    const units: [string | undefined, string][] = [
        [m[1], 'y'], [m[2], 'mo'], [m[3], 'w'], [m[4], 'd'],
        [m[5], 'h'], [m[6], 'min'], [m[7], 's'],
    ];
    const parts = units.filter(([v]) => v).map(([v, suffix]) => `${v}${suffix}`);
    return parts.length > 0 ? parts.join(' ') : iso;
}

/** Formats a date for the "expires …" aside, in the viewer's locale, date only. */
function formatDate(iso: string): string {
    return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

/**
 * Builds the notice shown beside the validity inputs from a pre-flight response.
 *
 * The parenthetical aside always names what the *other* layers would have allowed, because that is
 * the part that tells an operator whether raising the ceiling is even possible: a space cap of 730
 * days against a profile that allows three years is a space conversation, whereas the same 730
 * days against a profile that allows exactly 730 is not.
 */
export function describeCeiling(p: ValidityCeilingPreflight): CeilingNotice {
    const days = p.resolution.effectiveMaxDays;
    // The server counts whole days, so a ceiling of hours arrives as 0.
    const span = days >= 1 ? `${days} day${days === 1 ? '' : 's'}` : 'less than a day';
    const profileAllows = formatIso8601Duration(p.certProfileValidityPeriodMax) ?? '1y';
    const refuses = p.spaceCeilingApplies && p.spaceBehavior === 'Refuse';

    let text: string;
    switch (p.resolution.boundBy) {
        case 'Space':
            text = `Max ${span}, capped by space '${p.spaceName ?? 'unknown'}'`
                + ` (profile allows ${profileAllows})`;
            break;
        case 'IssuingCa':
            // Not a policy ceiling at all, and the only one of the three with a deadline attached:
            // it moves on its own as the CA ages, and the fix is to renew the CA.
            text = `Max ${span}, capped by issuing CA '${p.issuingCaName ?? 'unknown'}',`
                + ` which expires ${p.issuingCaNotAfter ? formatDate(p.issuingCaNotAfter) : 'sooner'}`;
            break;
        default:
            text = `Max ${span}, from certificate profile '${p.certProfileName}' (${profileAllows})`;
            break;
    }

    // Stated whenever the space refuses, not only when the space is the binding layer: the CA may
    // be the narrower limit today and stop being it after the CA is renewed, and an operator who
    // was never told about the refusal will meet it then.
    if (refuses && p.spaceMaxValidityDays > 0) {
        text += ` · Space '${p.spaceName ?? 'unknown'}' refuses requests beyond`
            + ` ${p.spaceMaxValidityDays} days rather than shortening them`;
    }

    return {
        text,
        maxInputValue: new Date(p.resolution.effectiveNotAfter).getTime() > new Date(p.resolution.notBefore).getTime()
            ? toDatetimeLocalValue(new Date(p.resolution.effectiveNotAfter)) : '',
        tone: refuses ? 'warn' : 'info',
    };
}

/** What issuance applies when a certificate profile sets no maximum validity. */
export const DEFAULT_PROFILE_VALIDITY_MAX = 'P1Y';

const DAY_MS = 24 * 60 * 60 * 1000;
/** The margin issuance keeps below the issuing CA's own expiry. */
const CA_EXPIRY_MARGIN_MS = 5 * 60 * 1000;
/** How far ahead the shortest span is sought: a request may wait for approval before it is issued. */
const SPAN_LOOKAHEAD_DAYS = 31;

/** Adds calendar months to a UTC instant the way .NET's `AddMonths` (and `AddYears`, as twelve months) does: the day is clamped to the month's last day. */
function addUtcMonths(d: Date, months: number): Date {
    const total = d.getUTCFullYear() * 12 + d.getUTCMonth() + months;
    const year = Math.floor(total / 12);
    const month = total - year * 12;
    const lastDay = new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
    return new Date(Date.UTC(year, month, Math.min(d.getUTCDate(), lastDay),
        d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds()));
}

/**
 * The length in milliseconds of an ISO 8601 duration that the server would compute at `at`, or
 * null when the server's parser (`Iso8601ParserUtil`) would refuse it. Years and months land on
 * the calendar in UTC from `at`, as .NET's `AddYears`/`AddMonths` do, so `P1M` is 28 to 31 days.
 */
export function isoDurationMs(iso: string, at: Date): number | null {
    const m = /^P(?!$)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?!$)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(iso.trim());
    if (!m) return null;
    const [y, mo, w, d, h, mi, s] = m.slice(1).map((v) => (v ? Number(v) : 0));
    // Years, then months, each clamped on its own: Feb 29 plus P1Y1M is Mar 28, as on the server.
    const calendar = addUtcMonths(addUtcMonths(at, y * 12), mo);
    const end = calendar.getTime() + (w * 7 + d) * DAY_MS + ((h * 60 + mi) * 60 + s) * 1000;
    return Number.isFinite(end) ? end - at.getTime() : null;
}

/**
 * The shortest span `iso` can be on any day from the day before `now` to a month after it. The
 * server measures a calendar duration on the day it issues, which can be after approval, and a
 * Not After one day past the profile's maximum is refused outright.
 */
function shortestSpanMs(iso: string, now: Date): number | null {
    let shortest: number | null = null;
    for (let day = -1; day <= SPAN_LOOKAHEAD_DAYS; day++) {
        const span = isoDurationMs(iso, new Date(now.getTime() + day * DAY_MS));
        if (span === null) return null;
        shortest = shortest === null ? span : Math.min(shortest, span);
    }
    return shortest;
}

/**
 * The Not After the request form fills in from the chosen profiles, as a local
 * `<input type="datetime-local">` value, or null when it cannot be worked out client-side and the
 * field is left as it is.
 *
 * It is the earliest of: Not Before plus the certificate profile's default validity when it names
 * one, which is what issuance gives a request that names no Not After; Not Before plus the
 * profile's maximum validity (`P1Y` when the profile sets none, as issuance applies), at its
 * shortest over the coming month; Not Before plus the space's ceiling, where it applies; five
 * minutes before the issuing CA expires; and the pre-flight's effective Not After, so the value is
 * never one the form flags as over the ceiling.
 * Seconds are dropped, which only shortens it. Issuance refuses a Not After past the profile's
 * maximum measured from Not Before, so every layer is measured from the form's own Not Before.
 *
 * @param notBefore The Not Before field's local value; null is returned when it is empty or unreadable.
 * @param profileMax The certificate profile's effective maximum: undefined while unknown, null when the profile sets none.
 * @param ceiling The pre-flight answer, or null when there is none.
 * @param now The current time.
 * @param profileDefault The certificate profile's effective default validity; null when it names none (the maximum applies).
 */
export function suggestedNotAfter(
    notBefore: string,
    profileMax: string | null | undefined,
    ceiling: ValidityCeilingPreflight | null,
    now: Date,
    profileDefault: string | null = null,
): string | null {
    if (profileMax === undefined || !notBefore) return null;
    const start = new Date(notBefore).getTime();
    if (Number.isNaN(start)) return null;
    const span = shortestSpanMs(profileMax ?? DEFAULT_PROFILE_VALIDITY_MAX, now);
    if (span === null) return null;
    const limits = [start + span];
    const defaultSpan = profileDefault ? isoDurationMs(profileDefault, now) : null;
    if (defaultSpan !== null && defaultSpan > 0) limits.push(start + defaultSpan);
    if (ceiling) {
        if (ceiling.spaceCeilingApplies && ceiling.spaceMaxValidityDays > 0) limits.push(start + ceiling.spaceMaxValidityDays * DAY_MS);
        if (ceiling.issuingCaNotAfter) limits.push(new Date(ceiling.issuingCaNotAfter).getTime() - CA_EXPIRY_MARGIN_MS);
        limits.push(new Date(ceiling.resolution.effectiveNotAfter).getTime());
    }
    const end = Math.min(...limits.filter((t) => !Number.isNaN(t)));
    return end > start ? toDatetimeLocalValue(new Date(end)) : null;
}

/**
 * True when the Not After currently typed into the form is past the effective ceiling.
 *
 * The date picker's `max` is not enough on its own. Browsers vary in whether they block an
 * out-of-range value or merely mark it invalid, and a value can arrive by paste or by keyboard in
 * either case — so the form checks the value rather than trusting the attribute to have prevented
 * it.
 *
 * @param notAfterLocalValue The raw `<input type="datetime-local">` value, i.e. local wall-clock.
 * @param p The pre-flight answer, or null when it has not loaded; null means "cannot tell", not "fine".
 */
export function exceedsCeiling(
    notAfterLocalValue: string,
    p: ValidityCeilingPreflight | null,
): boolean {
    if (!p || !notAfterLocalValue) return false;
    const requested = new Date(notAfterLocalValue);
    if (Number.isNaN(requested.getTime())) return false;
    return requested.getTime() > new Date(p.resolution.effectiveNotAfter).getTime();
}

/**
 * What the request form's Not Before holds while the requester has not typed one: empty until a
 * signing and a certificate profile are both chosen, so it is filled together with Not After;
 * then the value it already holds, or the current minute when it holds none.
 *
 * @param profilesChosen Whether a signing and a certificate profile are both chosen.
 * @param current The field's local value now.
 * @param now The current time.
 */
export function suggestedNotBefore(profilesChosen: boolean, current: string, now: Date): string {
    if (!profilesChosen) return '';
    return current || toDatetimeLocalValue(now);
}
