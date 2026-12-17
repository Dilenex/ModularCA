import { describe, expect, it } from 'vitest';
import { readTableQuery } from '@shared/tableQuery';
import {
    CERT_LIST_QUERY_DEFAULTS, certListViewValues, effectiveCertStatus, hasCertListFilter, savedViewStatus, withStatusKept,
} from '@adminui/pages/certListQuery';
import { sanLines } from '@adminui/pages/certListDisplay';

/** The Leaf Certificates list's status: active by default, but only for an address with no filter. */

const q = (search: string) => readTableQuery(search, CERT_LIST_QUERY_DEFAULTS);

describe('the status the certificate list shows', () => {
    it('opens on active certificates when the address names no filter', () => {
        expect(effectiveCertStatus(q(''))).toBe('active');
        // Page, page size and sort are not filters.
        expect(effectiveCertStatus(q('page=3&pageSize=50&sort=subject'))).toBe('active');
    });

    it('keeps every status for a link with a filter and no status', () => {
        for (const link of ['search=web01', 'caId=ca-1', 'notAfterFrom=2027-01-01&notAfterTo=2027-01-01', 'replaced=no', 'keyAlgorithm=ML-DSA', 'serial=0A']) {
            expect(effectiveCertStatus(q(link))).toBe('all');
        }
    });

    it('takes the status the address names, all included', () => {
        expect(effectiveCertStatus(q('status=all'))).toBe('all');
        expect(effectiveCertStatus(q('status=revoked&search=x'))).toBe('revoked');
        expect(effectiveCertStatus(q('status=expiring&replaced=no'))).toBe('expiring');
        expect(effectiveCertStatus(q('status=bogus'))).toBe('active');
    });

    it('does not count a CA filter that only repeats the console scope', () => {
        expect(hasCertListFilter(q('caId=ca-1'), 'ca-1')).toBe(false);
        expect(effectiveCertStatus(q('caId=ca-1'), 'ca-1')).toBe('active');
        expect(effectiveCertStatus(q('caId=ca-2'), 'ca-1')).toBe('all');
    });
});

describe('a filter change on the plain page', () => {
    it('writes the shown status out, so a typed search stays on active', () => {
        expect(withStatusKept(q(''), { search: 'web' })).toEqual({ search: 'web', status: 'active' });
        expect(withStatusKept(q('search=web'), { search: 'web2' })).toEqual({ search: 'web2', status: 'all' });
    });

    it('leaves a change alone that names the status, or when the address names one', () => {
        expect(withStatusKept(q(''), { status: 'all' })).toEqual({ status: 'all' });
        expect(withStatusKept(q('status=revoked'), { search: 'x' })).toEqual({ search: 'x' });
        expect(withStatusKept(q(''), { sort: 'subject' })).toEqual({ sort: 'subject' });
        // Re-sending a value already there is no change of filter.
        expect(withStatusKept(q(''), { search: '' })).toEqual({ search: '' });
    });
});

describe('saved views', () => {
    it('save the status they show', () => {
        expect(certListViewValues(q('')).status).toBe('active');
        expect(certListViewValues(q('search=x')).status).toBe('all');
    });

    it('read a view without a status, saved before the default, as every status', () => {
        expect(savedViewStatus(null)).toBe('all');
        expect(savedViewStatus('')).toBe('all');
        expect(savedViewStatus('expired')).toBe('expired');
    });
});

describe('the SANs in the side panel', () => {
    it('lists one name to a line', () => {
        expect(sanLines(['DNS:a.example', ' DNS:b.example ', '', 'IP:10.0.0.1'])).toEqual(['DNS:a.example', 'DNS:b.example', 'IP:10.0.0.1']);
        expect(sanLines('["DNS:a.example","Email:x@example.com"]')).toEqual(['DNS:a.example', 'Email:x@example.com']);
        expect(sanLines([{ type: 'DNS', value: 'c.example' }])).toEqual(['DNS:c.example']);
        expect(sanLines(null)).toEqual([]);
    });
});
