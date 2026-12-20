import { describe, expect, it } from 'vitest';
import { SPACE_DISABLE_WARNING, publicCaAddressServed, spaceDisableQuestion } from '@adminui/pages/disableWarnings';

const words = (text: string) => text.trim().split(/\s+/).length;

/** The space disable dialog says what relying parties lose, within the 20 to 40 word rule. */
describe('the space disable dialog', () => {
    it('says issuing stops, certificate downloads stop, and revocation and status keep working', () => {
        expect(spaceDisableQuestion('Branch')).toContain('stop issuing');
        expect(SPACE_DISABLE_WARNING).toContain("download its CAs' certificates while it is disabled");
        expect(SPACE_DISABLE_WARNING).toContain('revocation, CRLs and OCSP keep working');
        const total = words(spaceDisableQuestion('Branch')) + words(SPACE_DISABLE_WARNING);
        expect(total).toBeGreaterThanOrEqual(20);
        expect(total).toBeLessThanOrEqual(40);
    });
});

/** A CA's public certificate address serves only while the CA and its space are enabled. */
describe('the public CA address', () => {
    it('is served only while the CA and its space are both enabled', () => {
        expect(publicCaAddressServed({ isEnabled: true, spaceEnabled: true })).toBe(true);
        expect(publicCaAddressServed({ isEnabled: true })).toBe(true);
        expect(publicCaAddressServed({ isEnabled: false, spaceEnabled: true })).toBe(false);
        expect(publicCaAddressServed({ isEnabled: true, spaceEnabled: false })).toBe(false);
    });
});
