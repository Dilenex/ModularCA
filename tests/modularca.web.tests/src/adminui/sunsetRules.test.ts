import { describe, expect, it } from 'vitest';
import cases from './sunset-rule-cases.json';
import { hasRowErrors } from '@shared/components/rowTable';
import {
    SUNSET_ALGORITHM_SUGGESTIONS, SUNSET_COLUMNS, sunsetAlgorithmWarning, sunsetRowsFromList, sunsetRowsToList, sunsetRuleError,
} from '@adminui/pages/sunsetRules';

/**
 * Algorithm Sunset Rules as rows. The grammar must match ConfigInputRules.AlgorithmSunsetRuleError
 * (the cases are shared with ConfigInputRulesTests), and the rows must say the same thing.
 */
describe('sunset rules: parity with ConfigInputRules', () => {
    it.each(cases.accept)('accepts %j', (rule) => expect(sunsetRuleError(rule)).toBeNull());
    it.each(cases.reject)('refuses %j', (rule) => expect(sunsetRuleError(rule)).not.toBeNull());

    it('judges a rule as rows the same way as the whole string', () => {
        for (const rule of [...cases.accept, ...cases.reject]) {
            if (!rule.trim()) continue;
            const rows = sunsetRowsFromList([rule]);
            expect(hasRowErrors(rows, SUNSET_COLUMNS), rule).toBe(sunsetRuleError(rule) !== null);
        }
    });
});

describe('sunset rules: rows', () => {
    it('splits at the last colon, as the server does, and writes ALG:date back', () => {
        const rules = ['RSA-2048:2030-01-01', 'ECDSA-P-256 : 2035-06-30'];
        const rows = sunsetRowsFromList(rules);
        // A rule stored before scopes existed has none: it applies to every certificate and is written back as it was.
        expect(rows).toEqual([{ algorithm: 'RSA-2048', scope: '', date: '2030-01-01' }, { algorithm: 'ECDSA-P-256', scope: '', date: '2035-06-30' }]);
        expect(sunsetRowsToList(rows)).toEqual(['RSA-2048:2030-01-01', 'ECDSA-P-256:2035-06-30']);
    });

    it('keeps a rule with no date as a row missing its date', () => {
        const rows = sunsetRowsFromList(['RSA-2048']);
        expect(rows).toEqual([{ algorithm: 'RSA-2048', scope: '', date: '' }]);
        expect(hasRowErrors(rows, SUNSET_COLUMNS)).toBe(true);
    });

    it('drops blank rows on save', () => {
        expect(sunsetRowsToList([{ algorithm: '', scope: '', date: '' }, { algorithm: 'RSA', scope: '', date: '2030-01-01' }])).toEqual(['RSA:2030-01-01']);
    });

    it('reads a scope before the algorithm, whatever its case, and writes it back as the server spells it', () => {
        const rows = sunsetRowsFromList(['CA:RSA-2048:2030-01-01', 'endentity : ECDSA : 2031-06-30', 'RSA:2032-01-01']);
        expect(rows).toEqual([
            { algorithm: 'RSA-2048', scope: 'CA', date: '2030-01-01' },
            { algorithm: 'ECDSA', scope: 'EndEntity', date: '2031-06-30' },
            { algorithm: 'RSA', scope: '', date: '2032-01-01' },
        ]);
        expect(hasRowErrors(rows, SUNSET_COLUMNS)).toBe(false);
        expect(sunsetRowsToList(rows)).toEqual(['CA:RSA-2048:2030-01-01', 'EndEntity:ECDSA:2031-06-30', 'RSA:2032-01-01']);
    });

    it('offers the scope as a choice whose empty value is every certificate', () => {
        const scope = SUNSET_COLUMNS.find((c) => c.key === 'scope')!;
        expect(SUNSET_COLUMNS.map((c) => c.key)).toEqual(['algorithm', 'scope', 'date']);
        expect(scope.kind).toBe('select');
        expect(scope.required).toBeUndefined();
        expect(scope.placeholder).toBe('All certificates');
        expect(scope.options).toEqual([{ value: 'CA', label: 'CA certificates' }, { value: 'EndEntity', label: 'End-entity certificates' }]);
        // A scope chosen on an otherwise empty row is a row to finish, not a blank one.
        expect(hasRowErrors([{ algorithm: '', scope: 'CA', date: '' }], SUNSET_COLUMNS)).toBe(true);
        // A scope that is not one of the two is written as no scope: the row never invents a prefix.
        expect(sunsetRowsToList([{ algorithm: 'RSA', scope: 'Leaf', date: '2030-01-01' }])).toEqual(['RSA:2030-01-01']);
    });

    it('leaves a head that is not a scope and an algorithm whole, where its colon is marked', () => {
        for (const rule of ['Leaf:RSA:2030-01-01', 'CA:EndEntity:RSA:2030-01-01', 'CA::2030-01-01']) {
            const rows = sunsetRowsFromList([rule]);
            expect(rows[0].scope, rule).toBe('');
            expect(rows[0].algorithm, rule).toContain(':');
            expect(hasRowErrors(rows, SUNSET_COLUMNS), rule).toBe(true);
        }
    });

    it('warns, without blocking, on an algorithm the server never names', () => {
        expect(sunsetAlgorithmWarning('SHA-256')).toMatch(/not a name/);
        expect(sunsetAlgorithmWarning('rsa-8192')).toBeNull();
        expect(sunsetAlgorithmWarning('ML-DSA-87')).toBeNull();
        expect(sunsetAlgorithmWarning('1.2.840.113549.1.1.4')).toBeNull();
        expect(SUNSET_ALGORITHM_SUGGESTIONS.every((s) => sunsetAlgorithmWarning(s) === null && sunsetRuleError(`${s}:2030-01-01`) === null)).toBe(true);
        expect(hasRowErrors(sunsetRowsFromList(['SHA-256:2035-01-01']), SUNSET_COLUMNS)).toBe(false);
    });

    it('takes a Composite ML-DSA name, offered or not, as a name the server compares with', () => {
        for (const name of ['MLDSA65-ECDSA-P384-SHA512', 'mldsa65-rsa3072-pss-sha512', 'MLDSA87-Ed448-SHAKE256', 'MLDSA44-ECDSA-P256-SHA256']) {
            expect(sunsetRuleError(`${name}:2040-01-01`)).toBeNull();
            expect(sunsetAlgorithmWarning(name)).toBeNull();
            expect(hasRowErrors(sunsetRowsFromList([`${name}:2040-01-01`]), SUNSET_COLUMNS)).toBe(false);
        }
        // The server names a composite key without "id-", and a made-up composite matches nothing.
        expect(sunsetAlgorithmWarning('id-MLDSA65-ECDSA-P384-SHA512')).toMatch(/not a name/);
        expect(sunsetAlgorithmWarning('MLDSA65-ECDSA-P384')).toMatch(/not a name/);
        expect(sunsetAlgorithmWarning('Composite ML-DSA')).toMatch(/not a name/);
    });

    it('suggests the six composites a CA is offered, each with what it is made of', () => {
        const suggestions = SUNSET_COLUMNS[0].suggestions!;
        const composite = suggestions.filter((s) => s.value.startsWith('MLDSA'));
        expect(composite.map((s) => s.value)).toEqual([
            'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-P384-SHA512',
            'MLDSA65-Ed25519-SHA512', 'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
        ]);
        expect(composite[1].label).toBe('MLDSA65-ECDSA-P384-SHA512 (ML-DSA-65 with ECDSA P-384)');
        expect(suggestions.find((s) => s.value === 'RSA-2048')!.label).toBe('RSA-2048');
    });
});
