import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { colonHexPairs } from '@shared/hexPairs';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../shared/common/src/${file}`, import.meta.url)), 'utf8');

/** A fingerprint wraps between its byte pairs, never inside one, wherever the shared fields show it. */
describe('a colon-separated hex value', () => {
    it('is read as its byte pairs, and any other text is left alone', () => {
        expect(colonHexPairs('AB:cd:0F')).toEqual(['AB', 'cd', '0F']);
        expect(colonHexPairs(' AB:CD ')).toEqual(['AB', 'CD']);
        expect(colonHexPairs('ABCDEF')).toBeNull();
        expect(colonHexPairs('AB')).toBeNull();
        expect(colonHexPairs('ABC:DE')).toBeNull();
        expect(colonHexPairs('AB:CD:')).toBeNull();
        expect(colonHexPairs('2026-12-17 10:15')).toBeNull();
    });

    it('breaks only after a colon in the detail field and the copyable value', () => {
        const helper = source('components/HexPairs.tsx');
        expect(helper).toContain('className="break-normal"');
        expect(helper).toContain(':<wbr />');
        expect(source('components/cards/DetailField.tsx')).toContain('{mono ? breakBetweenPairs(value) : value}');
        expect(source('components/RecordFields.tsx')).toContain('{breakBetweenPairs(text)}');
    });
});
