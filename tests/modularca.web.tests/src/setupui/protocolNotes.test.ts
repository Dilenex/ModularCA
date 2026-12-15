import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { CMP_AFTER_SETUP_NOTE, EST_AFTER_SETUP_NOTE, afterSetupNote } from '@setupui/pages/protocolNotes';

/**
 * EST and CMP ticked in the wizard come up unfinished: EST refuses every enrollment until an
 * authentication method is on, and CMP signs with the CA key until it has a signer. The wizard
 * says so under the toggle and on the review, instead of leaving it to System Health.
 */
const source = (file: string) => readFileSync(resolve(__dirname, '../../../../modularca.setupui/src/pages', file), 'utf8');

describe('what setup leaves undone for a protocol', () => {
    it('is said only for a ticked EST or CMP', () => {
        const none = { enableEst: false, enableCmp: false };
        expect(afterSetupNote('enableEst', none)).toBeNull();
        expect(afterSetupNote('enableCmp', none)).toBeNull();
        expect(afterSetupNote('enableEst', { ...none, enableEst: true })).toBe(EST_AFTER_SETUP_NOTE);
        expect(afterSetupNote('enableCmp', { ...none, enableCmp: true })).toBe(CMP_AFTER_SETUP_NOTE);
        expect(afterSetupNote('enableAcme', { enableEst: true, enableCmp: true })).toBeNull();
    });

    it('names where the missing step is done', () => {
        expect(EST_AFTER_SETUP_NOTE).toContain('Protocol Configuration');
        expect(CMP_AFTER_SETUP_NOTE).toContain('CMP signing certificate');
    });

    it('is shown on the Security step and on the review', () => {
        expect(source('SecurityFeatures.tsx')).toContain('afterSetupNote(feature.key, data)');
        expect(source('Review.tsx')).toContain('security.enableEst && <p role="note"');
        expect(source('Review.tsx')).toContain('security.enableCmp && <p role="note"');
    });
});
