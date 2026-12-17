import { afterEach, describe, expect, it } from 'vitest';
import { browserTimeZone, dayBoundParam, localDayEnd, localDayFromNow, localDayOf, localDayStart, monthDays, retryWithoutTimeZone, timeZoneFallbackNotice } from '@adminui/pages/localDays';

describe('local days for the certificate list and the expiry calendar', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('sends a day as its own start and end where the reader is, not UTC midnight', () => {
        process.env.TZ = 'America/Denver';
        expect(dayBoundParam('2027-01-13', 'from')).toBe('2027-01-13T07:00:00.000Z');
        expect(dayBoundParam('2027-01-13', 'to')).toBe('2027-01-14T06:59:59.999Z');
        process.env.TZ = 'Asia/Tokyo';
        expect(dayBoundParam('2027-01-13', 'from')).toBe('2027-01-12T15:00:00.000Z');
        expect(dayBoundParam('2027-01-13', 'to')).toBe('2027-01-13T14:59:59.999Z');
        process.env.TZ = 'UTC';
        expect(dayBoundParam('2027-01-13', 'from')).toBe('2027-01-13T00:00:00.000Z');
        expect(dayBoundParam('2027-01-13', 'to')).toBe('2027-01-13T23:59:59.999Z');
    });

    it('puts a certificate ending Jan 14 06:26 UTC on Jan 13 in Denver, inside that day and outside the next', () => {
        process.env.TZ = 'America/Denver';
        const notAfter = new Date('2027-01-14T06:26:00Z');
        expect(localDayOf(notAfter)).toBe('2027-01-13');
        expect(notAfter >= localDayStart('2027-01-13')! && notAfter <= localDayEnd('2027-01-13')!).toBe(true);
        expect(notAfter >= localDayStart('2027-01-14')!).toBe(false);
    });

    it('keeps the next day\'s first second out of a day and its last millisecond in', () => {
        process.env.TZ = 'Europe/Berlin';
        const end = localDayEnd('2027-06-30')!;
        const nextStart = localDayStart('2027-07-01')!;
        expect(nextStart.getTime() - end.getTime()).toBe(1);
    });

    it('gives a day of 23 or 25 hours across a daylight saving change', () => {
        process.env.TZ = 'America/Denver';
        const hours = (day: string) => (localDayEnd(day)!.getTime() + 1 - localDayStart(day)!.getTime()) / 3_600_000;
        expect(hours('2027-03-14')).toBe(23);
        expect(hours('2027-11-07')).toBe(25);
        expect(hours('2027-11-08')).toBe(24);
        expect(dayBoundParam('2027-03-14', 'to')).toBe('2027-03-15T05:59:59.999Z');
    });

    it('passes on anything that is not a real day, for the server to read or refuse', () => {
        expect(dayBoundParam('2027-02-31', 'from')).toBe('2027-02-31');
        expect(dayBoundParam('2027-01-13T07:00:00Z', 'to')).toBe('2027-01-13T07:00:00Z');
        expect(localDayStart('13/01/2027')).toBeNull();
        expect(localDayEnd('')).toBeNull();
    });

    it('names a month by its first and last local day', () => {
        expect(monthDays(2027, 2)).toEqual({ first: '2027-02-01', last: '2027-02-28' });
        expect(monthDays(2028, 2)).toEqual({ first: '2028-02-01', last: '2028-02-29' });
        expect(monthDays(2027, 12)).toEqual({ first: '2027-12-01', last: '2027-12-31' });
    });

    it('counts days from today by the calendar, not by 24-hour steps', () => {
        process.env.TZ = 'America/Denver';
        // 11 PM on Mar 13 local: 30 days on is Apr 12, though a day on the way has 23 hours.
        const lateEvening = new Date('2027-03-14T06:00:00Z');
        expect(localDayOf(lateEvening)).toBe('2027-03-13');
        expect(localDayFromNow(0, lateEvening)).toBe('2027-03-13');
        expect(localDayFromNow(30, lateEvening)).toBe('2027-04-12');
    });

    it('reads the browser time zone', () => {
        expect(typeof browserTimeZone()).toBe('string');
    });
});

describe('counting in the reader\'s time zone, with a fallback', () => {
    it('asks again without the zone when the server does not know it, and only then', async () => {
        const asked: string[] = [];
        const get = (p: URLSearchParams) => {
            asked.push(p.toString());
            return p.has('timeZone') ? Promise.reject(Object.assign(new Error('bad zone'), { status: 400 })) : Promise.resolve('utc');
        };
        await expect(retryWithoutTimeZone(new URLSearchParams('timeZone=Mars%2FBase&caId=c'), get)).resolves.toBe('utc');
        expect(asked).toEqual(['timeZone=Mars%2FBase&caId=c', 'caId=c']);
        const failing = () => Promise.reject(Object.assign(new Error('down'), { status: 500 }));
        await expect(retryWithoutTimeZone(new URLSearchParams('timeZone=UTC'), failing)).rejects.toThrow('down');
    });

    it('says so only when the server counted in another zone', () => {
        expect(timeZoneFallbackNotice('This page', 'Asia/Tokyo', 'Asia/Tokyo')).toBeNull();
        expect(timeZoneFallbackNotice('This page', undefined, 'UTC')).toBeNull();
        const text = timeZoneFallbackNotice('This page', 'Asia/Tokyo', 'UTC')!;
        expect(text).toBe('This page counts days and months in UTC, because the server could not use your time zone (Asia/Tokyo). A certificate that expires near midnight can show a day off from the list.');
        expect(text.split(/\s+/).length).toBeLessThanOrEqual(40);
    });
});
