import { afterEach, describe, expect, it } from 'vitest';
import { commonNameOf, dnDisplayName, listDate, localDay, parseDn, sha256Fingerprint, thumbprintRows } from '@adminui/pages/listDisplay';

describe('the common name of a DN', () => {
    it('reads the CN wherever it stands', () => {
        expect(commonNameOf('CN=host.example,O=Org')).toBe('host.example');
        expect(commonNameOf('C=US, O=Org, CN=Issuing CA 1')).toBe('Issuing CA 1');
    });

    it('takes the attribute name in any case, or the OID', () => {
        expect(commonNameOf('cn=lower,O=Org')).toBe('lower');
        expect(commonNameOf('commonName=long,O=Org')).toBe('long');
        expect(commonNameOf('2.5.4.3=by-oid,O=Org')).toBe('by-oid');
        expect(commonNameOf('OID.2.5.4.3=by-oid,O=Org')).toBe('by-oid');
    });

    it('keeps an escaped comma, plus and quote inside the value', () => {
        expect(commonNameOf('CN=Smith\\, John,O=Org')).toBe('Smith, John');
        expect(commonNameOf('CN=a\\+b,O=Org')).toBe('a+b');
        expect(commonNameOf('CN=say \\"hi\\",O=Org')).toBe('say "hi"');
        expect(commonNameOf('CN=Smith\\2C John,O=Org')).toBe('Smith, John');
    });

    it('decodes UTF-8 byte escapes', () => {
        expect(commonNameOf('CN=Ren\\C3\\A9,O=Org')).toBe('René');
    });

    it('reads a quoted value with a comma in it', () => {
        expect(commonNameOf('CN="Smith, John",O=Org')).toBe('Smith, John');
    });

    it('finds the CN in a multi-valued RDN', () => {
        expect(commonNameOf('UID=jdoe+CN=John Doe,O=Org')).toBe('John Doe');
        expect(commonNameOf('CN=John Doe+UID=jdoe,O=Org')).toBe('John Doe');
    });

    it('does not take a CN-looking value of another attribute', () => {
        expect(commonNameOf('O=CN=fake,OU=Unit')).toBeNull();
        expect(commonNameOf('OU=Acme\\,CN=fake')).toBeNull();
    });

    it('takes the first non-empty CN', () => {
        expect(commonNameOf('CN=,CN=second,O=Org')).toBe('second');
        expect(commonNameOf('CN=first,CN=second')).toBe('first');
    });

    it('is null for a DN without a CN, and for nothing', () => {
        expect(commonNameOf('O=Org,C=US')).toBeNull();
        expect(commonNameOf('')).toBeNull();
        expect(commonNameOf(null)).toBeNull();
        expect(commonNameOf(undefined)).toBeNull();
    });

    it('accepts a semicolon between RDNs', () => {
        expect(commonNameOf('O=Org; CN=semi')).toBe('semi');
    });
});

describe('parsing a DN', () => {
    it('keeps the RDNs and their attributes in order', () => {
        expect(parseDn('CN=a+UID=b,O=Org')).toEqual([
            [{ type: 'CN', value: 'a' }, { type: 'UID', value: 'b' }],
            [{ type: 'O', value: 'Org' }],
        ]);
    });

    it('does not throw on a malformed DN', () => {
        expect(() => parseDn('garbage,=,\\')).not.toThrow();
    });
});

describe('what a list cell shows for a DN', () => {
    it('is the common name when there is one, else the DN, else empty', () => {
        expect(dnDisplayName('CN=host.example,O=Org')).toBe('host.example');
        expect(dnDisplayName('O=Org,C=US')).toBe('O=Org,C=US');
        expect(dnDisplayName(null)).toBe('');
    });
});

describe('the SHA-256 fingerprint of a certificate row', () => {
    const sha256 = 'AB'.repeat(32);

    it('reads the stored JSON object', () => {
        expect(sha256Fingerprint(JSON.stringify({ 'SHA 1': 'CD'.repeat(20), 'SHA 256': sha256 }))).toBe(sha256);
    });

    it('accepts other spellings of the key, separators and lower case', () => {
        expect(sha256Fingerprint({ 'SHA-256': sha256.toLowerCase() })).toBe(sha256);
        expect(sha256Fingerprint({ sha256: sha256.match(/.{2}/g)!.join(':') })).toBe(sha256);
    });

    it('is null when there is none or it is not a SHA-256 value', () => {
        expect(sha256Fingerprint(null)).toBeNull();
        expect(sha256Fingerprint('')).toBeNull();
        expect(sha256Fingerprint('not json')).toBeNull();
        expect(sha256Fingerprint(JSON.stringify({ 'SHA 1': 'CD'.repeat(20) }))).toBeNull();
        expect(sha256Fingerprint(JSON.stringify({ 'SHA 256': 'ABC' }))).toBeNull();
        expect(sha256Fingerprint('[1,2]')).toBeNull();
    });
});

describe('a date in a list column', () => {
    const NOW = new Date('2026-12-15T12:00:00Z');
    const hasTime = (s: string) => /\d{1,2}:\d{2}/.test(s);

    it('shows the date alone more than a year away', () => {
        const far = listDate('2126-12-12T23:26:00Z', NOW);
        expect(hasTime(far)).toBe(false);
        expect(far).toMatch(/2126/);
        expect(hasTime(listDate('2028-01-20T00:00:00Z', NOW))).toBe(false);
    });

    it('shows the date alone more than a year back', () => {
        expect(hasTime(listDate('2024-06-01T10:00:00Z', NOW))).toBe(false);
    });

    it('keeps the time within a year, either way', () => {
        expect(hasTime(listDate('2027-03-03T09:15:00Z', NOW))).toBe(true);
        expect(hasTime(listDate('2026-12-01T09:15:00Z', NOW))).toBe(true);
        expect(hasTime(listDate(new Date('2027-12-14T12:00:00Z'), NOW))).toBe(true);
    });

    it('is a dash for nothing or an unreadable date', () => {
        expect(listDate(null, NOW)).toBe('-');
        expect(listDate(undefined, NOW)).toBe('-');
        expect(listDate('', NOW)).toBe('-');
        expect(listDate('not a date', NOW)).toBe('-');
    });
});

describe('localDay', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('is the day where the reader is, the one listDate shows', () => {
        process.env.TZ = 'America/New_York';
        expect(localDay('2051-12-13T01:26:00Z')).toBe('Dec 12, 2051');
        expect(listDate('2051-12-13T01:26:00Z', new Date('2026-12-16T12:00:00Z'))).toBe('Dec 12, 2051');
        process.env.TZ = 'UTC';
        expect(localDay('2051-12-13T01:26:00Z')).toBe('Dec 13, 2051');
    });

    it('marks a missing or unreadable date', () => {
        expect(localDay(null)).toBe('-');
        expect(localDay('not a date', 'none')).toBe('none');
    });
});

describe('thumbprintRows', () => {
    it('gives one row for each hash, in the order stored', () => {
        expect(thumbprintRows('{"SHA 1":"AA","SHA 256":"BB"}')).toEqual([{ hash: 'SHA 1', value: 'AA' }, { hash: 'SHA 256', value: 'BB' }]);
        expect(thumbprintRows({ 'SHA 256': 'BB' })).toEqual([{ hash: 'SHA 256', value: 'BB' }]);
    });

    it('is null for anything but a set of hashes', () => {
        for (const value of [null, '', 'AA:BB', '[]', '{}']) expect(thumbprintRows(value)).toBeNull();
    });
});
