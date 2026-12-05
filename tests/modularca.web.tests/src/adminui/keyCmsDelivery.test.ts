import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    KEY_CMS_NOTICE, NO_KEM_RECIPIENT, type KemRecipientCandidate,
    cmsFileName, keyCmsBody, offersKeyCms, recipientLabel, settleRecipient,
} from '@adminui/pages/keyCmsDelivery';

/**
 * The second form of a held key's one delivery: encrypted to one of the caller's own ML-KEM
 * certificates. Pinned here: when the choice is offered, what the notice says and how long it is,
 * how a recipient reads, which one is held, and the body and file name; and that every page that
 * offers the .pfx passes both routes of its own API.
 */

const words = (text: string) => text.trim().split(/\s+/).length;
const a: KemRecipientCandidate = { serialNumber: '1A2B', subject: 'CN=alice,O=Example Lab', algorithm: 'ML-KEM-768', notAfter: '2027-12-04T12:00:00Z' };
const b: KemRecipientCandidate = { serialNumber: '3C4D', subject: 'O=Example Lab', algorithm: 'ML-KEM-1024', notAfter: 'not a date' };

describe('the choice', () => {
    it('is offered only with both routes', () => {
        expect(offersKeyCms('/x/key-cms', '/x/kem-recipients')).toBe(true);
        expect(offersKeyCms('/x/key-cms', undefined)).toBe(false);
        expect(offersKeyCms(undefined, '/x/kem-recipients')).toBe(false);
    });

    it('has a cyan notice of 20 to 40 words that says what it is for and what opening it needs', () => {
        expect(words(KEY_CMS_NOTICE)).toBeGreaterThanOrEqual(20);
        expect(words(KEY_CMS_NOTICE)).toBeLessThanOrEqual(40);
        expect(KEY_CMS_NOTICE).toContain('never under a password sent in this session');
        expect(KEY_CMS_NOTICE).toContain('KEMRecipientInfo');
        expect(KEY_CMS_NOTICE).toContain('few tools have one yet');
        expect(NO_KEM_RECIPIENT).toContain('I Have an ML-KEM Key');
    });

    it('reads a recipient by its name, set, serial and end', () => {
        expect(recipientLabel(a)).toBe('alice · ML-KEM-768 · serial 1A2B · until Dec 4, 2027');
        expect(recipientLabel(b)).toBe('O=Example Lab · ML-KEM-1024 · serial 3C4D · until not a date');
    });

    it('holds the chosen recipient while it is listed, else the first, else none', () => {
        expect(settleRecipient('3C4D', [a, b])).toBe('3C4D');
        expect(settleRecipient('GONE', [a, b])).toBe('1A2B');
        expect(settleRecipient('', [])).toBe('');
    });

    it('sends the serial and saves a .p7m', () => {
        expect(keyCmsBody('1A2B')).toEqual({ recipientSerial: '1A2B' });
        expect(cmsFileName('alice')).toBe('alice-key.p7m');
    });
});

describe('the pages', () => {
    const repo = resolve(__dirname, '../../../..');
    const read = (p: string) => readFileSync(join(repo, 'modularca.adminui/src', p), 'utf8');

    it('pass the key-cms route and the recipient list of their own API wherever the .pfx is offered', () => {
        const self = read('pages/self/CertificateRequests.tsx');
        expect(self).toContain('/api/v1/user/requests/${encodeURIComponent(req.id)}/key-cms');
        expect(self).toContain('recipientsEndpoint="/api/v1/user/requests/kem-recipients"');
        const detail = read('pages/CertificateRequestDetail.tsx');
        expect(detail).toContain('/api/v1/admin/requests/${encodeURIComponent(csrId(csr))}/key-cms');
        expect(detail).toContain('recipientsEndpoint="/api/v1/admin/requests/kem-recipients"');
        expect(read('pages/self/RequestCertificate.tsx')).toContain("kemRecipients: '/api/v1/user/requests/kem-recipients'");
        expect(read('pages/IssueCertificate.tsx')).toContain("kemRecipients: '/api/v1/admin/requests/kem-recipients'");
        expect(read('components/CertificateRequestForm.tsx')).toContain('cmsEndpoint={endpoints.keyCms?.(success.requestId)}');
    });
});
