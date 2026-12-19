import { describe, expect, it } from 'vitest';
import type { ValidityCeilingPreflight } from '@shared/generated';
import {
    describeCeiling, exceedsCeiling, formatIso8601Duration, isoDurationMs, suggestedNotAfter, suggestedNotBefore, toDatetimeLocalValue,
} from '@adminui/pages/validityCeiling';

/**
 * The pure half of the Issue Certificate form's validity pre-flight.
 *
 * Two things here are worth covering rather than trusting.
 *
 * The local-time conversion is the first. `<input type="datetime-local">` reads and writes LOCAL
 * wall-clock components while the ceiling arrives as a UTC instant, and building one from the other
 * through `toISOString()` is precisely the defect that once shipped in this form's `notBefore`: the
 * field opened pre-filled one UTC offset in the future, and every certificate it produced was
 * invalid to every relying party until that time arrived. A `max` built the same way would silently
 * permit an over-long request west of UTC and silently forbid a legal one east of it.
 *
 * The second is naming the binding layer. The whole reason the endpoint returns which of the three
 * limits won is that "Max 730 days" alone sends an operator to whichever screen they guess first —
 * and naming the wrong one sends them to the wrong screen with confidence, which is worse.
 */

/** A pre-flight response with the boring fields filled in; each test overrides what it is about. */
function preflight(over: Omit<Partial<ValidityCeilingPreflight>, 'resolution'> & {
    // Omit-then-re-add rather than intersecting: `Partial<T> & { resolution?: Partial<R> }`
    // intersects the two `resolution` members, so the field ends up requiring the FULL shape and
    // every override has to restate the fields it is not interested in.
    resolution?: Partial<ValidityCeilingPreflight['resolution']>;
} = {}): ValidityCeilingPreflight {
    const { resolution, ...rest } = over;
    return {
        resolution: {
            notBefore: '2026-01-01T00:00:00Z',
            effectiveNotAfter: '2028-01-01T00:00:00Z',
            effectiveMaxDays: 730,
            boundBy: 'Space',
            certProfileNotAfter: '2029-01-01T00:00:00Z',
            spaceNotAfter: '2028-01-01T00:00:00Z',
            issuingCaNotAfter: '2036-01-01T00:00:00Z',
            ...resolution,
        },
        signingProfileName: 'issuing-ca-signing',
        certProfileName: 'TLS Server',
        certProfileValidityPeriodMax: 'P3Y',
        issuingCaName: 'Acme Issuing CA',
        issuingCaNotAfter: '2036-01-01T00:00:00Z',
        spaceName: 'Acme Corp',
        spaceMaxValidityDays: 730,
        spaceBehavior: 'Shorten',
        spaceCeilingApplies: true,
        ...rest,
    };
}

describe('toDatetimeLocalValue', () => {
    it('emits local wall-clock components, not a UTC clock reading', () => {
        // Constructed from local components so the assertion holds in any TZ the suite runs in.
        // The failure this guards is a value offset by the host's UTC offset — which on a UTC host
        // is invisible, so the test must not depend on the host being UTC either.
        const d = new Date(2027, 2, 9, 14, 5);

        expect(toDatetimeLocalValue(d)).toBe('2027-03-09T14:05');
    });

    it('zero-pads every component', () => {
        // '2027-3-9T4:5' is not a value the input will accept, so it silently renders as empty and
        // the bound `max` quietly stops constraining anything.
        expect(toDatetimeLocalValue(new Date(2027, 0, 2, 3, 4))).toBe('2027-01-02T03:04');
    });
});

describe('formatIso8601Duration', () => {
    it('renders the common single-unit forms compactly', () => {
        expect(formatIso8601Duration('P3Y')).toBe('3y');
        expect(formatIso8601Duration('P18M')).toBe('18mo');
        expect(formatIso8601Duration('P90D')).toBe('90d');
        expect(formatIso8601Duration('PT12H')).toBe('12h');
    });

    it('reads the T separator rather than mistaking minutes for months', () => {
        // The exact misparse that once made PT30M — thirty minutes, the obvious choice for a
        // short-lived certificate — mean thirty MONTHS on the server side.
        expect(formatIso8601Duration('PT30M')).toBe('30min');
        expect(formatIso8601Duration('P30M')).toBe('30mo');
    });

    it('echoes anything it does not recognise instead of guessing', () => {
        // This string sits next to a number the operator is about to act on. Showing the raw P… the
        // profile actually stores is honest; inventing a duration is not.
        expect(formatIso8601Duration('nonsense')).toBe('nonsense');
        expect(formatIso8601Duration('P')).toBe('P');
    });

    it('treats an unset maximum as absent, for the caller to default', () => {
        expect(formatIso8601Duration(null)).toBeNull();
        expect(formatIso8601Duration(undefined)).toBeNull();
    });
});

describe('describeCeiling', () => {
    it('names the space, and what the profile would have allowed, when the space binds', () => {
        const notice = describeCeiling(preflight());

        expect(notice.text).toContain('Max 730 days');
        expect(notice.text).toContain("capped by space 'Acme Corp'");
        expect(notice.text).toContain('profile allows 3y');
        expect(notice.tone).toBe('info');
    });

    it('does not call a ceiling of hours "0 days"', () => {
        // The server counts whole days, so a ten-hour profile arrives as 0.
        const hours = describeCeiling(preflight({ resolution: { effectiveMaxDays: 0, boundBy: 'CertProfile' }, certProfileValidityPeriodMax: 'PT10H' }));
        expect(hours.text).toContain('Max less than a day');
        expect(hours.text).not.toContain('0 days');
        expect(describeCeiling(preflight({ resolution: { effectiveMaxDays: 1 } })).text).toContain('Max 1 day,');
    });

    it('names the issuing CA and its expiry when the CA binds', () => {
        // A different remedy from the other two — renew the CA — so it must not be reported as a
        // policy ceiling.
        const notice = describeCeiling(preflight({
            resolution: { boundBy: 'IssuingCa', effectiveMaxDays: 100 },
        }));

        expect(notice.text).toContain("capped by issuing CA 'Acme Issuing CA'");
        expect(notice.text).not.toContain('capped by space');
    });

    it('names the certificate profile when nothing narrower applies', () => {
        const notice = describeCeiling(preflight({
            resolution: { boundBy: 'CertProfile', effectiveMaxDays: 1095 },
            spaceMaxValidityDays: 0,
        }));

        expect(notice.text).toContain("certificate profile 'TLS Server'");
        expect(notice.text).toContain('1095');
    });

    it('says a refusing space refuses, and warns rather than informs', () => {
        // Rendering Refuse and Shorten identically is wrong in one of the two cases: on Shorten the
        // operator gets a shorter certificate, on Refuse they get nothing.
        const notice = describeCeiling(preflight({ spaceBehavior: 'Refuse' }));

        expect(notice.text).toContain('refuses requests beyond 730 days');
        expect(notice.tone).toBe('warn');
    });

    it('mentions a refusing space even while the issuing CA is the narrower limit today', () => {
        // The CA stops being the constraint the moment it is renewed, and an operator who was never
        // told about the refusal meets it then.
        const notice = describeCeiling(preflight({
            spaceBehavior: 'Refuse',
            resolution: { boundBy: 'IssuingCa', effectiveMaxDays: 100 },
        }));

        expect(notice.text).toContain('refuses requests beyond');
    });

    it('does not threaten a refusal when the space has no ceiling to refuse against', () => {
        // 0 is unlimited and is what every space carries after the migration, so a space switched
        // to Refuse before a ceiling was ever typed in refuses nothing.
        const notice = describeCeiling(preflight({
            spaceBehavior: 'Refuse',
            spaceMaxValidityDays: 0,
            resolution: { boundBy: 'CertProfile' },
        }));

        expect(notice.text).not.toContain('refuses requests beyond');
    });

    it('leaves the picker unbounded when the ceiling has already passed', () => {
        // An expired issuing CA yields zero usable days. A `max` of the current instant would make
        // every value invalid with no explanation; the server is still the authority.
        const notice = describeCeiling(preflight({ resolution: { effectiveMaxDays: 0, effectiveNotAfter: '2026-01-01T00:00:00Z' } }));

        expect(notice.maxInputValue).toBe('');
    });

    it('bounds the picker for a ceiling of hours', () => {
        // A short-lived profile arrives as zero whole days; the picker still stops at its end.
        const notice = describeCeiling(preflight({ resolution: { effectiveMaxDays: 0, effectiveNotAfter: '2026-01-01T10:00:00Z' } }));

        expect(notice.text).toContain('less than a day');
        expect(notice.maxInputValue).toBe(toDatetimeLocalValue(new Date('2026-01-01T10:00:00Z')));
    });

    it('bounds the picker with a local wall-clock value, not a UTC one', () => {
        const iso = '2028-06-15T18:30:00Z';
        const notice = describeCeiling(preflight({ resolution: { effectiveNotAfter: iso } }));

        // Expected value rebuilt from the local getters rather than from the function under test,
        // so this fails if `max` is ever derived from toISOString(). Written this way rather than
        // asserting a literal because the suite must hold in whatever timezone it runs in — and a
        // literal that only holds on a UTC host would pass on CI and hide the bug everywhere else.
        const d = new Date(iso);
        const pad = (v: number) => String(v).padStart(2, '0');
        expect(notice.maxInputValue).toBe(
            `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
            + `T${pad(d.getHours())}:${pad(d.getMinutes())}`);
    });
});

describe('exceedsCeiling', () => {
    const p = preflight({ resolution: { effectiveNotAfter: '2028-01-01T00:00:00Z' } });

    it('is true for a local value past the ceiling', () => {
        expect(exceedsCeiling(toDatetimeLocalValue(new Date('2028-06-01T00:00:00Z')), p)).toBe(true);
    });

    it('is false for a local value inside the ceiling', () => {
        expect(exceedsCeiling(toDatetimeLocalValue(new Date('2027-06-01T00:00:00Z')), p)).toBe(false);
    });

    it('is false exactly on the ceiling', () => {
        // An off-by-one here would flag a request for precisely what is permitted, which is the one
        // request where the warning most undermines trust in the rest of them.
        expect(exceedsCeiling(toDatetimeLocalValue(new Date('2028-01-01T00:00:00Z')), p)).toBe(false);
    });

    it('reports nothing while the pre-flight is unknown', () => {
        // Null means "cannot tell", not "fine". Warning on an unanswered pre-flight would put a red
        // line under every form that could not reach the endpoint.
        expect(exceedsCeiling('2030-01-01T00:00', null)).toBe(false);
    });

    it('reports nothing for an empty or unparseable value', () => {
        expect(exceedsCeiling('', p)).toBe(false);
        expect(exceedsCeiling('not-a-date', p)).toBe(false);
    });
});

describe('isoDurationMs', () => {
    const DAY = 24 * 60 * 60 * 1000;

    it('measures years and months on the calendar from the given instant, in UTC', () => {
        expect(isoDurationMs('P1Y', new Date('2027-03-10T00:00:00Z'))).toBe(366 * DAY);
        expect(isoDurationMs('P1Y', new Date('2028-03-10T00:00:00Z'))).toBe(365 * DAY);
        expect(isoDurationMs('P1M', new Date('2027-01-31T00:00:00Z'))).toBe(28 * DAY);
        expect(isoDurationMs('P90D', new Date('2027-01-31T00:00:00Z'))).toBe(90 * DAY);
        expect(isoDurationMs('PT30M', new Date('2027-01-31T00:00:00Z'))).toBe(30 * 60 * 1000);
        expect(isoDurationMs('P1W', new Date('2027-01-31T00:00:00Z'))).toBe(7 * DAY);
    });

    it('clamps years and then months, as the server does: Feb 29 plus P1Y1M is Mar 28', () => {
        const from = new Date('2028-02-29T12:00:00Z');
        expect(isoDurationMs('P1Y1M', from)).toBe(Date.UTC(2029, 2, 28, 12) - from.getTime());
    });

    it('refuses what the server refuses', () => {
        for (const bad of ['P', 'PT', 'PT0.5H', 'nonsense', '1Y']) expect(isoDurationMs(bad, new Date()), bad).toBeNull();
    });
});

describe('suggestedNotAfter', () => {
    const DAY = 24 * 60 * 60 * 1000;
    // Built from local components, like the field's own value, so the suite holds in any timezone.
    const start = new Date(2026, 5, 15, 9, 30);
    const notBefore = toDatetimeLocalValue(start);
    const now = new Date('2026-06-15T08:00:00Z');
    const after = (ms: number) => toDatetimeLocalValue(new Date(start.getTime() + ms));
    const far = preflight({
        resolution: { effectiveNotAfter: '2040-01-01T00:00:00Z' },
        issuingCaNotAfter: '2040-01-01T00:00:00Z',
        spaceMaxValidityDays: 0,
    });

    it('waits while the profile maximum is unknown, or Not Before is empty or unreadable', () => {
        expect(suggestedNotAfter(notBefore, undefined, null, now)).toBeNull();
        expect(suggestedNotAfter('', 'P90D', null, now)).toBeNull();
        expect(suggestedNotAfter('not-a-date', 'P90D', null, now)).toBeNull();
    });

    it('is Not Before plus the profile maximum', () => {
        expect(suggestedNotAfter(notBefore, 'P90D', null, now)).toBe(after(90 * DAY));
        expect(suggestedNotAfter(notBefore, 'P90D', far, now)).toBe(after(90 * DAY));
    });

    it('is one year when the profile sets no maximum, as issuance applies', () => {
        expect(suggestedNotAfter(notBefore, null, null, now)).toBe(after(365 * DAY));
    });

    it('takes the shortest the duration can be over the coming month, so issuance after approval does not refuse it', () => {
        // From Jan 31, P1M is 28 days; issued on Jan 15 it would be 31.
        expect(suggestedNotAfter(notBefore, 'P1M', null, new Date('2027-01-15T00:00:00Z'))).toBe(after(28 * DAY));
        // A year from Feb 19, 2028 is 366 days, but from Mar 1 it is 365.
        expect(suggestedNotAfter(notBefore, 'P1Y', null, new Date('2028-02-20T00:00:00Z'))).toBe(after(365 * DAY));
        expect(suggestedNotAfter(notBefore, 'P1Y', null, new Date('2027-03-10T00:00:00Z'))).toBe(after(366 * DAY));
    });

    it('keeps to the space ceiling, measured from Not Before, where it applies', () => {
        const space = { ...far, spaceMaxValidityDays: 730, spaceCeilingApplies: true };
        expect(suggestedNotAfter(notBefore, 'P3Y', space, now)).toBe(after(730 * DAY));
        expect(suggestedNotAfter(notBefore, 'P3Y', { ...space, spaceCeilingApplies: false }, now)).toBe(after(3 * 365 * DAY + DAY));
    });

    it('ends five minutes before the issuing CA expires', () => {
        const caEnd = new Date(start.getTime() + 100 * DAY + 2 * 60 * 1000);
        const ca = { ...far, issuingCaNotAfter: caEnd.toISOString() };
        expect(suggestedNotAfter(notBefore, 'P1Y', ca, now)).toBe(toDatetimeLocalValue(new Date(caEnd.getTime() - 5 * 60 * 1000)));
    });

    it('is never past the pre-flight ceiling, so the form does not flag its own value', () => {
        const effective = new Date(start.getTime() + 200 * DAY);
        const p = { ...far, resolution: { ...far.resolution, effectiveNotAfter: effective.toISOString() } };
        const value = suggestedNotAfter(notBefore, 'P1Y', p, now)!;
        expect(value).toBe(toDatetimeLocalValue(effective));
        expect(exceedsCeiling(value, p)).toBe(false);
    });

    it('starts from the profile\'s default validity, held to the maximum and the ceilings', () => {
        expect(suggestedNotAfter(notBefore, 'P397D', null, now, 'P365D')).toBe(after(365 * DAY));
        expect(suggestedNotAfter(notBefore, 'P90D', null, now, 'P365D')).toBe(after(90 * DAY));
        expect(suggestedNotAfter(notBefore, null, null, now, 'P30D')).toBe(after(30 * DAY));
        expect(suggestedNotAfter(notBefore, 'P397D', null, now, null)).toBe(after(397 * DAY));
        const space = { ...far, spaceMaxValidityDays: 200, spaceCeilingApplies: true };
        expect(suggestedNotAfter(notBefore, 'P397D', space, now, 'P365D')).toBe(after(200 * DAY));
    });

    it('ignores a default it cannot read, and still waits while the maximum is unknown', () => {
        expect(suggestedNotAfter(notBefore, 'P90D', null, now, 'ninety days')).toBe(after(90 * DAY));
        expect(suggestedNotAfter(notBefore, undefined, null, now, 'P30D')).toBeNull();
    });

    it('gives nothing when no end is later than Not Before', () => {
        const expired = { ...far, issuingCaNotAfter: new Date(start.getTime() - DAY).toISOString() };
        expect(suggestedNotAfter(notBefore, 'P1Y', expired, now)).toBeNull();
        expect(suggestedNotAfter(notBefore, 'PT0.5H', null, now)).toBeNull();
    });
});

describe('suggestedNotBefore', () => {
    const now = new Date(2026, 5, 15, 9, 30, 42);

    it('stays empty until a signing and a certificate profile are chosen, as Not After does', () => {
        expect(suggestedNotBefore(false, '', now)).toBe('');
        expect(suggestedNotBefore(false, '2026-06-15T09:30', now)).toBe('');
    });

    it('then takes the current minute in local time, or keeps what it holds', () => {
        expect(suggestedNotBefore(true, '', now)).toBe(toDatetimeLocalValue(now));
        expect(suggestedNotBefore(true, '', now)).toBe('2026-06-15T09:30');
        expect(suggestedNotBefore(true, '2026-07-01T08:00', now)).toBe('2026-07-01T08:00');
    });
});
