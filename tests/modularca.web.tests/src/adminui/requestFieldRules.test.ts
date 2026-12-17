import { describe, expect, it } from 'vitest';
import {
    dnFieldPlaceholder, dnRuleInWords, errorsShown, fieldsFilledByCsr, isRequiredField, patternInWords, verdictShown, visibleDnFields,
} from '@adminui/pages/requestFieldRules';

/** The certificate fields of the request form: what is offered, what the boxes say, when errors show. */

const FIELDS = ['CN', 'O', 'OU', 'L', 'ST', 'C'];
const HOSTNAME = '^[a-z0-9]([a-z0-9\\-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9\\-]*[a-z0-9])?)*$';

describe('the subject fields offered', () => {
    const rules = [
        { field: 'CN', requirement: 'Required' },
        { field: 'O', requirement: 'Forbidden' },
        { field: 'OU', requirement: 'forbidden' },
        { field: 'C', requirement: 'Forbidden', fixedValue: 'US' },
    ];

    it('leaves out the fields the profile forbids when filling in by hand', () => {
        expect(visibleDnFields(FIELDS, rules, null)).toEqual(['CN', 'L', 'ST', 'C']);
    });

    it('shows a forbidden field a pasted CSR carries', () => {
        expect(visibleDnFields(FIELDS, rules, { CN: 'web', O: 'Acme', OU: '' })).toEqual(['CN', 'O', 'L', 'ST', 'C']);
    });
});

describe('what a box and its line say', () => {
    it('puts the full field name in the box', () => {
        expect(dnFieldPlaceholder('CN', undefined)).toBe('Common name');
        expect(dnFieldPlaceholder('O', { field: 'O', requirement: 'Optional', defaultValue: 'Acme' })).toBe('Organization (Acme if left empty)');
        expect(dnFieldPlaceholder('C', { field: 'C', requirement: 'Optional', fixedValue: 'US' })).toBe('Country (two-letter code): US');
        expect(dnFieldPlaceholder('DC', undefined)).toBe('DC');
    });

    it('says the rule in words and keeps the pattern for the hover', () => {
        expect(dnRuleInWords({ field: 'CN', requirement: 'Required', regex: HOSTNAME, maxLength: 64 }))
            .toEqual({ text: 'Required. Must be a host name in lower case, such as www.example.com. Up to 64 characters.', pattern: HOSTNAME });
        expect(dnRuleInWords({ field: 'OU', requirement: 'Optional', regex: '^ops-' }))
            .toEqual({ text: 'Optional. Must be the pattern the request profile sets.', pattern: '^ops-' });
        expect(dnRuleInWords({ field: 'C', requirement: 'Required', fixedValue: 'US', regex: '^[A-Z]{2}$' }))
            .toEqual({ text: 'Set by the profile to US.', pattern: null });
        expect(dnRuleInWords({ field: 'O', requirement: 'Forbidden' })?.text).toBe('Not allowed by the profile; clear it.');
        expect(dnRuleInWords(undefined)).toBeNull();
        expect(patternInWords(' ^[A-Z]{2}$ ')).toBe('two capital letters, such as US');
    });

    it('marks a field required only when the requester must fill it in', () => {
        expect(isRequiredField({ field: 'CN', requirement: 'required' })).toBe(true);
        expect(isRequiredField({ field: 'C', requirement: 'Required', fixedValue: 'US' })).toBe(false);
        expect(isRequiredField(undefined)).toBe(false);
    });
});

describe('when errors show', () => {
    const results = [{ field: 'CN', status: 'error' as const }, { field: 'O', status: 'valid' as const }];

    it('waits until the field is left or submission is tried', () => {
        expect(verdictShown(false, false)).toBe(false);
        expect(verdictShown(true, false)).toBe(true);
        expect(verdictShown(false, true)).toBe(true);
        expect(errorsShown(results, false, new Set(), false, false)).toBe(false);
        expect(errorsShown(results, false, new Set(['O']), false, false)).toBe(false);
        expect(errorsShown(results, false, new Set(['CN']), false, false)).toBe(true);
        expect(errorsShown(results, false, new Set(), false, true)).toBe(true);
    });

    it('shows SAN errors once the list is left', () => {
        expect(errorsShown([], true, new Set(), false, false)).toBe(false);
        expect(errorsShown([], true, new Set(), true, false)).toBe(true);
    });

    it('judges at once what a parsed CSR filled in', () => {
        expect([...fieldsFilledByCsr({ CN: 'web', O: '', OU: ' ' })]).toEqual(['CN']);
    });
});
