import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REVOKE_REPLACED_LABEL, issueBody, issueReport, issueWarnings, replacedCertificateLine, replacesCertificate } from '@adminui/pages/replacedCertificate';
import { subjectEdited } from '@adminui/components/reissueNames';
import { noticeText } from '@shared/notifications/notice';

/**
 * Issuing a request that replaces a certificate (a reissue under new names that waited for an
 * approver): the Issue dialog offers to revoke the certificate it replaces, ticked, naming it, and
 * the choice is sent only for such a request. This project has no browser, so nothing here shows
 * the dialog drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const replacing = { supersedesCertificateId: 'c-1', supersedesCertificateSerial: '0A1B', supersedesCertificateSubject: 'CN=host.example' };

describe('the issue body', () => {
    it('carries the choice for a request that replaces a certificate', () => {
        expect(issueBody('r-1', null, replacing, true)).toEqual({ csrId: 'r-1', revokeReplaced: true });
        expect(issueBody('r-1', '2027-01-01T00:00:00Z', replacing, false)).toEqual({ csrId: 'r-1', notAfter: '2027-01-01T00:00:00Z', revokeReplaced: false });
    });

    it('leaves it out for any other request', () => {
        expect(issueBody('r-1', null, { supersedesCertificateId: null }, false)).toEqual({ csrId: 'r-1' });
        expect(issueBody('r-1', null, null, true)).toEqual({ csrId: 'r-1' });
    });
});

describe('the replaced certificate', () => {
    it('is named by subject and serial', () => {
        expect(replacesCertificate(replacing)).toBe(true);
        expect(replacesCertificate({})).toBe(false);
        const line = replacedCertificateLine(replacing);
        expect(line).toContain('CN=host.example');
        expect(line).toContain('0A1B');
    });
});

describe('the issue dialog', () => {
    const source = read('modularca.adminui/src/pages/CertificateRequestDetail.tsx');

    it('ticks the checkbox by default each time it opens', () => {
        expect(source).toMatch(/useState\(true\)/);
        expect(source).toContain('setRevokeReplaced(true); setIssueOpen(true);');
        expect(REVOKE_REPLACED_LABEL).toBe('Revoke the certificate it replaces');
    });

    it('shows the checkbox and the line only for a request that replaces a certificate, and sends the choice', () => {
        const choice = read('modularca.adminui/src/components/RevokeReplacedChoice.tsx');
        expect(choice).toMatch(/replacesCertificate\(request\) \? \(\s*<div[^>]*>\s*<label[^>]*>\s*<input type="checkbox" checked=\{checked\}/);
        expect(choice).toContain('{replacedCertificateLine(request)}');
        expect(choice).toMatch(/\) : null;/);
        expect(source).toContain('<RevokeReplacedChoice request={csr} checked={revokeReplaced} onChange={setRevokeReplaced}');
        expect(source).toContain("apiPost<any>('/api/v1/admin/certificates/issue', issueBody(id!, notAfter, csr, revokeReplaced))");
    });
});

describe('the issue dialog of the request list', () => {
    const source = read('modularca.adminui/src/pages/CertificateRequests.tsx');

    it('offers the choice for each selected request, ticked again each time it opens', () => {
        expect(source).toContain('<RevokeReplacedChoice request={c} checked={!keepReplaced[cid]}');
        expect(source).toContain('setKeepReplaced((prev) => ({ ...prev, [cid]: !revoke }))');
        expect(source).toMatch(/const openBulk = [^\n]*setKeepReplaced\(\{\}\);/);
    });

    it('sends each request its own choice through the one body builder', () => {
        expect(source).toContain("const result = await apiPost('/api/v1/admin/certificates/issue', issueBody(cid, notAfter, c, !keepReplaced[cid]), { toast: false })");
        expect(source).not.toMatch(/csrId: cid/);
    });

    it('opens the same dialog from the side panel', () => {
        expect(source).toMatch(/openBulk\('issue', ?\[c\]\)/);
    });
});

describe('an issued request whose replaced certificate was not revoked', () => {
    const notRevoked = (serial: string) => ({ pem: 'x', diagnostics: [{
        severity: 'warning', code: 'MCA-RES-009', title: 'Replaced certificate not revoked',
        detail: `The certificate was issued, but revoking the certificate it replaces (${serial}) failed: The signer did not answer.`,
        remediation: 'Revoke the replaced certificate by hand, with the reason Superseded.',
    }] });
    const clean = { pem: 'x', diagnostics: [] };

    it('is a warning that stays, names the request and says to revoke by hand, in 20 to 40 words', () => {
        const report = issueReport('CN=new.example', notRevoked('0A1B'));
        expect(report.severity).toBe('warning');
        expect(report.duration).toBe(0);
        const text = noticeText(report.notice);
        expect(text).toContain('CN=new.example');
        expect(text).toContain('0A1B');
        expect(text).toContain('by hand');
        const words = `${report.notice.detail} ${report.notice.remediation}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('leaves a clean issue, and any other warning, to the ordinary toast time', () => {
        expect(issueReport('CN=a', clean)).toEqual({ severity: 'success', notice: { title: 'Certificate issued for CN=a' } });
        expect(issueReport('CN=a', { diagnostics: [{ severity: 'warning', code: 'MCA-ISS-003', title: 'T', detail: 'D' }] }).duration).toBeUndefined();
    });

    it('is reported for each such request of a bulk issue, and for no other', () => {
        const reports = [issueReport('CN=a', clean), issueReport('CN=b', notRevoked('0B')), issueReport('CN=c', notRevoked('0C'))];
        expect(issueWarnings([reports[0]])).toBeNull();
        expect(issueWarnings(reports.slice(0, 2))).toBe(reports[1]);
        const both = issueWarnings(reports)!;
        expect(both.severity).toBe('warning');
        expect(both.duration).toBe(0);
        expect(both.notice.items).toHaveLength(2);
        expect(both.notice.items![0]).toContain('CN=b');
        expect(both.notice.items![1]).toContain('CN=c');
    });

    it('is shown by both pages through the one helper, beside the count on the list', () => {
        const page = read('modularca.adminui/src/pages/CertificateRequestDetail.tsx');
        const list = read('modularca.adminui/src/pages/CertificateRequests.tsx');
        expect(page).toContain('showToast(report.severity, report.notice, report.duration);');
        expect(list).toContain('issued.push(issueReport(subjectToIssue(c), result));');
        expect(list).toMatch(/if \(ok > 0\) showToast\('success'[^\n]*\n\s*const warnings = issueWarnings\(issued\);\n\s*if \(warnings\) showToast\(warnings\.severity, warnings\.notice, warnings\.duration\);/);
    });
});

describe('subjectEdited', () => {
    it('reads a look-alike letter as a change, as the server does', () => {
        expect(subjectEdited({ CN: 'admin' }, { CN: 'adm\u0131n' }, ['CN'])).toBe(true);
        expect(subjectEdited({ CN: 'Kelvin' }, { CN: '\u212Aelvin' }, ['CN'])).toBe(true);
        expect(subjectEdited({ CN: 'Admin' }, { CN: 'ADMIN' }, ['CN'])).toBe(false);
    });
});
