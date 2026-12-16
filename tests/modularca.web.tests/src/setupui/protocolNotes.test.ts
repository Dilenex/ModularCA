import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { EST_AFTER_SETUP_NOTE, afterSetupNote, cmpAfterSetupNote } from '@setupui/pages/protocolNotes';

/**
 * EST and CMP ticked in the wizard come up unfinished: EST refuses every enrollment until an
 * authentication method is on, and CMP signs with the CA key until it has a signer. The wizard
 * says so under the toggle and on the review, instead of leaving it to System Health, and names
 * the CA that serves CMP: the Issuing CA, or the root while none is created.
 */
const source = (file: string) => readFileSync(resolve(__dirname, '../../../../modularca.setupui/src/pages', file), 'utf8');

describe('what setup leaves undone for a protocol', () => {
    it('is said only for a ticked EST or CMP', () => {
        const none = { enableEst: false, enableCmp: false };
        expect(afterSetupNote('enableEst', none, true)).toBeNull();
        expect(afterSetupNote('enableCmp', none, true)).toBeNull();
        expect(afterSetupNote('enableEst', { ...none, enableEst: true }, true)).toBe(EST_AFTER_SETUP_NOTE);
        expect(afterSetupNote('enableCmp', { ...none, enableCmp: true }, true)).toBe(cmpAfterSetupNote(true));
        expect(afterSetupNote('enableCmp', { ...none, enableCmp: true }, false)).toBe(cmpAfterSetupNote(false));
        expect(afterSetupNote('enableAcme', { enableEst: true, enableCmp: true }, true)).toBeNull();
    });

    it('names where the missing step is done', () => {
        expect(EST_AFTER_SETUP_NOTE).toContain('Protocol Configuration');
        expect(cmpAfterSetupNote(true)).toContain('CMP signing certificate');
    });

    it("names the Issuing CA's key, or the root's while no Issuing CA is created", () => {
        expect(cmpAfterSetupNote(true)).toContain("signed with the Issuing CA's own key.");
        expect(cmpAfterSetupNote(true)).not.toContain('root');
        expect(cmpAfterSetupNote(false)).toContain("signed with the root CA's own key.");
    });

    it('is shown on the Security step and on the review', () => {
        expect(source('SecurityFeatures.tsx')).toContain('afterSetupNote(feature.key, data, issuingCa)');
        expect(source('Review.tsx')).toContain('security.enableEst && <p role="note"');
        expect(source('Review.tsx')).toContain('security.enableCmp && <p role="note" className="text-xs text-warn pt-1">{cmpAfterSetupNote(issuingCa.create)}</p>');
    });
});
