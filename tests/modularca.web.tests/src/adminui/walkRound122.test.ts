import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { periodText } from '@shared/periodText';
import { describeStepUpOperation } from '@shared-auth/components/stepUpOpText';
import { pendingReissuePath, pendingReissueText } from '@adminui/pages/pendingReissue';

/**
 * The console findings of the 1.22 walk: periods in words in the Issue dialog, the step-up text of
 * a reissue, whole change tags, and the certificate page's notice of a reissue that waits. This
 * project has no browser, so nothing here shows a page drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const words = (text: string) => text.split(/\s+/).filter(Boolean).length;

describe('the issue dialog of a request', () => {
    it('gives the profile\u2019s longest validity in words', () => {
        expect(periodText('P397D')).toBe('397 days');
        const source = read('modularca.adminui/src/pages/CertificateRequestDetail.tsx');
        expect(source).toContain('(max validity ${periodText(certProfile.validityPeriodMax)})');
        expect(source).not.toContain('(max validity ${certProfile.validityPeriodMax})');
    });
});

describe('the names comparison', () => {
    it('keeps each change tag whole while the name beside it wraps', () => {
        const source = read('modularca.adminui/src/components/NamesToIssue.tsx');
        const tags = source.match(/<span className="[^"]*">\(\{\w+\}\)<\/span>/g) ?? [];
        expect(tags).toHaveLength(2);
        for (const tag of tags) expect(tag).toContain('whitespace-nowrap');
        expect(source).toContain('className="break-all pl-2"');
    });
});

describe('the step-up text of a reissue', () => {
    it('says the key is kept, except for the Web TLS certificate', () => {
        expect(describeStepUpOperation('reissue-cert', '0A1B')).toBe('Reissue a certificate over its current key');
        expect(describeStepUpOperation('reissue-cert')).toBe('Reissue a certificate over its current key');
        expect(describeStepUpOperation('reissue-cert', 'webtls')).toBe('Reissue the Web TLS certificate with a new key');
        expect(describeStepUpOperation('revoke-cert', 'webtls')).not.toContain('Web TLS');
        expect(read('shared/authenticated/src/components/StepUpMfaModal.tsx')).toContain('describeStepUpOperation(operation, targetId)');
    });
});

describe('the certificate page while a reissue waits', () => {
    const waiting = { requestId: 'r-1', status: 'PendingApproval', subjectName: 'CN=new.example' };

    it('names what waits and for what, in 20 to 40 words', () => {
        const approved = { ...waiting, status: 'Approved' };
        expect(pendingReissueText(waiting)).toContain('waits for approval');
        expect(pendingReissueText({ ...waiting, status: 'PartiallyApproved' })).toContain('waits for approval');
        expect(pendingReissueText(approved)).toContain('waits for an operator to issue it');
        for (const text of [pendingReissueText(waiting), pendingReissueText(approved), pendingReissueText({ ...waiting, subjectName: null })]) {
            expect(words(`${text} View the request`)).toBeGreaterThanOrEqual(20);
            expect(words(`${text} View the request`)).toBeLessThanOrEqual(40);
        }
    });

    it('shows one info notice, only when the server names a request, linking it', () => {
        const source = read('modularca.adminui/src/pages/CertificateDetail.tsx');
        expect(source).toMatch(/\{cert\.pendingReissue && \(\s*<p role="status" className="[^"]*bg-info-soft[^"]*text-info/);
        expect(source).toContain('to={pendingReissuePath(cert.pendingReissue)}');
        expect(pendingReissuePath(waiting)).toBe('/certificates/requests/r-1');
    });

    it('links the replacement of a revoked certificate', () => {
        const source = read('modularca.adminui/src/pages/CertificateDetail.tsx');
        const banner = source.slice(source.indexOf('>REVOKED<'), source.indexOf('{cert.pendingReissue && ('));
        expect(banner).toContain('to={`/certificates/${cert.replacedBySerial}`}');
    });
});
