import { describe, expect, it } from 'vitest';
import { displaySerial } from '@shared/serial';

/**
 * The server stores and returns a serial in whole octets, as OpenSSL prints it; up to 0.4.5 it
 * was minimal hex. The consoles show whole octets whichever of the two they are given.
 */
describe('a serial as the consoles show it', () => {
    it('has a leading zero when it is in the minimal form of 0.4.5, with an odd number of digits', () => {
        expect(displaySerial('2C06C00CB8D82FBE8931387809E6DA6')).toBe('02C06C00CB8D82FBE8931387809E6DA6');
        expect(displaySerial('A')).toBe('0A');
    });

    it('is left as it is when it already has whole octets, which is every serial the server now sends', () => {
        expect(displaySerial('E8790FF9CBADC6BD5C0D3B1F7A82613E')).toBe('E8790FF9CBADC6BD5C0D3B1F7A82613E');
        expect(displaySerial('02C06C00CB8D82FBE8931387809E6DA6')).toBe('02C06C00CB8D82FBE8931387809E6DA6');
        expect(displaySerial('0A')).toBe('0A');
    });

    it('is empty for nothing, and untouched for anything that is not hex', () => {
        expect(displaySerial(null)).toBe('');
        expect(displaySerial(undefined)).toBe('');
        expect(displaySerial('')).toBe('');
        expect(displaySerial('—')).toBe('—');
    });
});
