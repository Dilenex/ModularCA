import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CHANGED_NAMES_NOTICE, reissuedText, subjectEdited } from '@adminui/components/reissueNames';

/**
 * The reissue dialog: changed names may make a reissue wait for an approver, so the dialog says
 * so before it is submitted, and a reissue answered as awaiting approval is not announced as a
 * certificate. This project has no browser, so nothing here shows the dialog drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const FIELDS = ['CN', 'O'] as const;

describe('subjectEdited', () => {
    it('does not count retyping a value in another case or with spaces', () => {
        expect(subjectEdited({ CN: 'host.example', O: 'Acme' }, { CN: ' HOST.example ', O: 'acme' }, FIELDS)).toBe(false);
    });

    it('counts a changed, added or removed field', () => {
        expect(subjectEdited({ CN: 'host.example', O: 'Acme' }, { CN: 'other.example', O: 'Acme' }, FIELDS)).toBe(true);
        expect(subjectEdited({ CN: 'host.example', O: '' }, { CN: 'host.example', O: 'Acme' }, FIELDS)).toBe(true);
        expect(subjectEdited({ CN: 'host.example', O: 'Acme' }, { CN: 'host.example', O: '' }, FIELDS)).toBe(true);
    });
});

describe('the reissue dialog', () => {
    const source = read('modularca.adminui/src/components/CertificateReissueModal.tsx');

    it('keeps its notice to 20 to 40 words', () => {
        const words = CHANGED_NAMES_NOTICE.split(/\s+/).filter(Boolean).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('shows the notice, in the info color, once the subject or a name changed', () => {
        expect(source).toMatch(/\(subjectChanged \|\| sansChanged\) && \(\s*<p className="[^"]*text-info[^"]*">\s*\{CHANGED_NAMES_NOTICE\}/);
    });

    it('says what decides whether the reissue waits, and names nobody who must approve', () => {
        expect(CHANGED_NAMES_NOTICE).toContain('for requests made by hand');
        expect(CHANGED_NAMES_NOTICE).not.toMatch(/a protocol uses it|someone else/);
    });

    it('names the new serial of a certificate reissued at once', () => {
        expect(reissuedText({ serialNumber: '0A1B2C' })).toBe('Reissued, new serial 0A1B2C');
        expect(reissuedText({})).toBe('Reissued');
        expect(source).toContain('const headline = reissuedText(result);');
        expect(source).not.toContain('newSerialNumber');
    });

    it('keeps its top edge in place as notices appear', () => {
        expect(source).toContain('className="fixed inset-0 z-50 flex items-start justify-center pt-[5vh] bg-scrim"');
        expect(source).toMatch(/max-h-\[90vh\] flex flex-col/);
    });

    it('reports a reissue awaiting approval as information, not as an issued certificate', () => {
        expect(source).toMatch(/if \(result\?\.awaitsApproval\) \{\s*onSuccess\(result\.message, 'info'\);/);
    });
});
