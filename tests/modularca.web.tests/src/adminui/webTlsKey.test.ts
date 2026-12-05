import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    ML_DSA_LEVELS, WEB_TLS_KEY_HINT, defaultKeySizeOf, formKeyOf, normalizeKeySize, requestKeyAlgorithm,
} from '@adminui/pages/webTlsKey';
import { ML_DSA_CONSOLE_KEY_WARNING, SLH_DSA_CONSOLE_KEY_WARNING } from '@shared/keyFamily';
import { POST_QUANTUM_KEY_WARNING } from '@adminui/pages/caKeyChoice';

/**
 * The console's own (Web TLS) certificate may have an RSA, ECDSA or ML-DSA key. The reissue form
 * sends an ML-DSA level as its parameter set, starts on the key of the certificate in service,
 * and warns in amber, as the setup wizard does, before an ML-DSA key is chosen. The text claims
 * no more than the field report of December 2026: Edge on Windows 11 opened such a console,
 * Firefox did not.
 */
const words = (text: string): number => text.trim().split(/\s+/).length;
const page = (path: string): string => readFileSync(resolve(__dirname, '../../../..', path), 'utf8');

describe('the Web TLS reissue form', () => {
    it('sends an ML-DSA level as its parameter set and every other key as it is', () => {
        expect([...ML_DSA_LEVELS]).toEqual(['44', '65', '87']);
        for (const level of ML_DSA_LEVELS) expect(requestKeyAlgorithm('ML-DSA', level)).toBe(`ML-DSA-${level}`);
        expect(requestKeyAlgorithm('ECDSA', '384')).toBe('ECDSA');
        expect(requestKeyAlgorithm('RSA', '3072')).toBe('RSA');
    });

    it('starts on the key of the certificate in service, and on ECDSA P-256 for a key it does not offer', () => {
        expect(formKeyOf('ML-DSA-65', '65')).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '65' });
        expect(formKeyOf('ML-DSA-87', '0')).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '87' });
        expect(formKeyOf('ml-dsa-44', null)).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '44' });
        expect(formKeyOf('ECDSA', 'P-384')).toEqual({ keyAlgorithm: 'ECDSA', keySize: '384' });
        expect(formKeyOf('RSA', '4096')).toEqual({ keyAlgorithm: 'RSA', keySize: '4096' });
        expect(formKeyOf('RSA', null)).toEqual({ keyAlgorithm: 'RSA', keySize: '2048' });
        for (const other of ['SLH-DSA-SHA2-128F', 'Ed25519', 'MLDSA65-ECDSA-P384-SHA512', null, undefined])
            expect(formKeyOf(other, '0')).toEqual({ keyAlgorithm: 'ECDSA', keySize: '256' });
        expect(normalizeKeySize('P-521')).toBe('521');
    });

    it('picks a size the select offers when the algorithm changes', () => {
        expect(defaultKeySizeOf('ML-DSA')).toBe('65');
        expect(defaultKeySizeOf('RSA')).toBe('2048');
        expect(defaultKeySizeOf('ECDSA')).toBe('256');
    });

    it('says why the list is short without saying that no browser accepts a post-quantum key', () => {
        expect(WEB_TLS_KEY_HINT).toContain('RSA, ECDSA and ML-DSA are offered');
        expect(WEB_TLS_KEY_HINT).toContain('SLH-DSA and Composite ML-DSA have not been tested in any browser');
        expect(WEB_TLS_KEY_HINT.toLowerCase()).not.toContain('no browser');
        expect(WEB_TLS_KEY_HINT).not.toContain('browsers accept no other');
    });

    it('shows the shared amber warning under the key and in the confirmation while ML-DSA is chosen', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain("from '@shared/keyFamily'");
        expect(source).toContain('<FieldHint id="webtls-mldsa-warning" tone="warn">{ML_DSA_CONSOLE_KEY_WARNING}</FieldHint>');
        expect(source).toContain("{form.keyAlgorithm === 'ML-DSA' && <p className=\"mt-2 text-warn\">{ML_DSA_CONSOLE_KEY_WARNING}</p>}");
        expect(source).toContain('keyAlgorithm: requestKeyAlgorithm(form.keyAlgorithm, form.keySize)');
    });
});

describe('the warnings for a post-quantum console key', () => {
    it('keep to the length of a console notice', () => {
        for (const text of [ML_DSA_CONSOLE_KEY_WARNING, SLH_DSA_CONSOLE_KEY_WARNING, POST_QUANTUM_KEY_WARNING]) {
            expect(words(text)).toBeGreaterThanOrEqual(20);
            expect(words(text)).toBeLessThanOrEqual(40);
        }
    });

    it('say what was seen for ML-DSA and the way back, and claim nothing about untested browsers', () => {
        expect(ML_DSA_CONSOLE_KEY_WARNING).toBe(
            'Only some browsers can open the console over an ML-DSA certificate: Edge on Windows 11 was seen to, Firefox was not. '
            + 'If locked out, move config/api-tls.pfx aside on the host and restart for an ECDSA certificate.');
        expect(SLH_DSA_CONSOLE_KEY_WARNING).toContain('SLH-DSA has not been tested in any browser');
        for (const text of [ML_DSA_CONSOLE_KEY_WARNING, SLH_DSA_CONSOLE_KEY_WARNING, POST_QUANTUM_KEY_WARNING])
            for (const claim of ['Chrome', 'Safari', 'no browser', 'No browser', 'most browsers'])
                expect(text).not.toContain(claim);
    });

    it('are the ones the setup wizard shows on its Web TLS step, in amber', () => {
        const source = page('modularca.setupui/src/pages/WebTlsCertificate.tsx');
        expect(source).toContain("from '@shared/keyFamily'");
        expect(source).toContain('<p id="webTlsKeyWarning" role="note" className="text-xs text-warn">⚠ {ML_DSA_CONSOLE_KEY_WARNING}</p>');
        expect(source).toContain('<p id="webTlsKeyWarning" role="note" className="text-xs text-warn">⚠ {SLH_DSA_CONSOLE_KEY_WARNING}</p>');
        expect(source).not.toContain('most browsers and clients refuse');
    });
});
