import { describe, expect, it } from 'vitest';
import {
    brandInitials, brandLines, caAnchor, caDisplayName, caEntryLink, caList, commonName, firstAddress, listsIntermediate,
    offersDeltaCrl, organization, ownerName, refreshText, revokedText, rootsFirst, startsExpanded, tabTitle,
    type PublicCa,
} from '@publicui/pages/publicCa';

/** What the public pages make of the anonymous CA list: names, whose CA it is, and the tab titles. */
const ca = (subjectDN: string, extra: Partial<PublicCa> = {}): PublicCa => ({ serialNumber: '0A1B', subjectDN, ...extra });

describe('a CA subject', () => {
    it('gives its common name and organization, unescaped', () => {
        expect(commonName('CN=CA3 Root CA,O=CA3 Test Lab')).toBe('CA3 Root CA');
        expect(organization('CN=CA3 Root CA,O=CA3 Test Lab')).toBe('CA3 Test Lab');
        expect(organization('CN=Root, O=Example\\, Inc., C=US')).toBe('Example, Inc.');
        expect(commonName('O="Quoted, Org",CN=Caf\\C3\\A9 Root')).toBe('Café Root');
        expect(commonName('2.5.4.3=Oid Root')).toBe('Oid Root');
        expect(commonName('O=No Name')).toBeNull();
        expect(commonName(null)).toBeNull();
    });

    it('leads a CA entry with the common name, then the name, then the serial', () => {
        expect(caDisplayName(ca('CN=CA3 Root CA,O=CA3 Test Lab', { name: 'root' }))).toBe('CA3 Root CA');
        expect(caDisplayName(ca('O=Org', { name: 'root' }))).toBe('root');
        expect(caDisplayName(ca(''))).toBe('0A1B');
    });
});

describe('whose CA this is', () => {
    it('is the organization every root names', () => {
        const cas = [
            ca('CN=Issuing,O=Other', { isRoot: false }),
            ca('CN=Root A,O=CA3 Test Lab', { isRoot: true }),
            ca('CN=Root B,O=CA3 Test Lab', { isRoot: true }),
        ];
        expect(ownerName(cas)).toBe('CA3 Test Lab');
    });

    it('is the only root\'s common name when it names no organization, and nothing when roots disagree', () => {
        expect(ownerName([ca('CN=Lone Root', { isRoot: true })])).toBe('Lone Root');
        expect(ownerName([ca('CN=A,O=One', { isRoot: true }), ca('CN=B,O=Two', { isRoot: true })])).toBeNull();
        expect(ownerName([ca('CN=A', { isRoot: true }), ca('CN=B', { isRoot: true })])).toBeNull();
        expect(ownerName([])).toBeNull();
    });

    it('reads every CA when none is marked a root', () => {
        expect(ownerName([ca('CN=X,O=Same'), ca('CN=Y,O=Same')])).toBe('Same');
    });
});

describe('the tab titles', () => {
    it('repeat the page heading, then whose CA it is', () => {
        expect(tabTitle('/crl', 'CA3 Test Lab')).toBe('CRL Downloads · CA3 Test Lab');
        expect(tabTitle('/certificates/', 'CA3 Test Lab')).toBe('CA Certificates · CA3 Test Lab');
        expect(tabTitle('/crl', null)).toBe('CRL Downloads');
        expect(tabTitle('/', 'CA3 Test Lab')).toBe('CA3 Test Lab');
        expect(tabTitle('/', null)).toBe('Certificate Authority');
        expect(tabTitle('/nowhere', null)).toBe('Page not found');
    });
});

describe('the list', () => {
    it('is the array, or an envelope\'s items, or empty', () => {
        expect(caList([ca('CN=A')])).toHaveLength(1);
        expect(caList({ items: [ca('CN=A')] })).toHaveLength(1);
        expect(caList(null)).toEqual([]);
        expect(caList('x')).toEqual([]);
    });

    it('puts roots first and keeps the server order otherwise', () => {
        const order = rootsFirst([ca('CN=I1'), ca('CN=R', { isRoot: true }), ca('CN=I2')]).map((c) => commonName(c.subjectDN));
        expect(order).toEqual(['R', 'I1', 'I2']);
    });

    it('offers a delta CRL only when the endpoint says a current one exists', () => {
        expect(offersDeltaCrl(ca('CN=A', { deltaCrlAvailable: true }))).toBe(true);
        expect(offersDeltaCrl(ca('CN=A', { deltaCrlAvailable: false }))).toBe(false);
        expect(offersDeltaCrl(ca('CN=A'))).toBe(false);
    });

    it('gives the first address, or none', () => {
        expect(firstAddress(['http://pki.example.test/crl/root', 'http://other.example.test'])).toBe('http://pki.example.test/crl/root');
        expect(firstAddress([])).toBeNull();
        expect(firstAddress(null)).toBeNull();
    });
});

describe('the header brand', () => {
    it('carries whose CA this is, with Certificate Authority as the small line', () => {
        expect(brandLines('Example Corp')).toEqual({ title: 'Example Corp', subtitle: 'Certificate Authority' });
        expect(brandLines(null)).toEqual({ title: 'Certificate Authority', subtitle: 'Public pages' });
    });

    it('badges the initials of whose CA this is, or CA', () => {
        expect(brandInitials('Example Corp')).toBe('EC');
        expect(brandInitials('example')).toBe('E');
        expect(brandInitials('Ünited  Test, Lab')).toBe('ÜT');
        expect(brandInitials(null)).toBe('CA');
        expect(brandInitials(' , ')).toBe('CA');
    });
});

describe('a CA\'s entry on CA Certificates', () => {
    it('is named by its label, else its name, else its serial, safe in an address', () => {
        expect(caAnchor(ca('CN=A', { label: 'ca3-root', name: 'CA3 Root' }))).toBe('ca-ca3-root');
        expect(caAnchor(ca('CN=A', { name: 'CA3 Root/Lab' }))).toBe('ca-ca3-root-lab');
        expect(caAnchor(ca('CN=A'))).toBe('ca-0a1b');
        expect(caEntryLink(ca('CN=A', { label: 'root' }))).toEqual({ pathname: '/certificates', hash: '#ca-root' });
    });

    it('starts open when it is the only CA or the address names it', () => {
        const root = ca('CN=R', { label: 'root' });
        expect(startsExpanded(root, 1, '')).toBe(true);
        expect(startsExpanded(root, 2, '')).toBe(false);
        expect(startsExpanded(root, 2, '#ca-root')).toBe(true);
        expect(startsExpanded(root, 2, 'ca-root')).toBe(true);
        expect(startsExpanded(root, 2, '#ca-other')).toBe(false);
    });

    it('explains intermediates only when one is listed', () => {
        expect(listsIntermediate([ca('CN=R', { isRoot: true })])).toBe(false);
        expect(listsIntermediate([ca('CN=R')])).toBe(false);
        expect(listsIntermediate([ca('CN=R', { isRoot: true }), ca('CN=I', { isRoot: false })])).toBe(true);
    });
});

describe('a CA\'s CRL', () => {
    it('says how often it is refreshed, from the schedule\'s interval in minutes', () => {
        expect(refreshText(30)).toBe('Refreshed every 30 minutes');
        expect(refreshText(1)).toBe('Refreshed every minute');
        expect(refreshText(60)).toBe('Refreshed every hour');
        expect(refreshText(90)).toBe('Refreshed every 90 minutes');
        expect(refreshText(360)).toBe('Refreshed every 6 hours');
        expect(refreshText(1440)).toBe('Refreshed every day');
        expect(refreshText(2880)).toBe('Refreshed every 2 days');
        expect(refreshText(10080)).toBe('Refreshed every week');
        for (const none of [null, undefined, 0, -5, 2.5]) expect(refreshText(none)).toBeNull();
    });

    it('counts the certificates it lists', () => {
        expect(revokedText(0)).toBe('No certificates revoked');
        expect(revokedText(1)).toBe('1 certificate revoked');
        expect(revokedText(1234)).toBe('1,234 certificates revoked');
        for (const none of [null, undefined, -1, 1.5]) expect(revokedText(none)).toBeNull();
    });
});
