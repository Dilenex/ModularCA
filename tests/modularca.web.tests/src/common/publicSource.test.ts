import { describe, expect, it } from 'vitest';
import { publicSourceLinks } from '@publicui/components/publicSource';
import { DEFAULT_LICENSE, UPSTREAM_SOURCE_URL } from '@shared/components/sourceUrls';

/** The public footer's source offer names no build: its links are pinned to no commit. */
describe('the public source offer', () => {
    it('links the configured repository as it is, and the notices on its default branch', () => {
        expect(publicSourceLinks({ sourceCodeUrl: 'https://github.com/example/fork/', license: 'AGPL-3.0-or-later' })).toEqual({
            sourceHref: 'https://github.com/example/fork',
            noticesHref: 'https://github.com/example/fork/blob/HEAD/THIRD-PARTY-NOTICES.md',
            license: 'AGPL-3.0-or-later',
        });
        expect(publicSourceLinks({ sourceCodeUrl: 'https://git.example.com/ca.git', license: 'AGPL-3.0-only' }).sourceHref)
            .toBe('https://git.example.com/ca.git');
    });

    it('falls back to the upstream repository and license before or without an answer', () => {
        for (const info of [null, {}, { sourceCodeUrl: '', license: 7 }]) {
            const links = publicSourceLinks(info);
            expect(links.sourceHref).toBe(UPSTREAM_SOURCE_URL);
            expect(links.noticesHref).toBe(`${UPSTREAM_SOURCE_URL}/blob/HEAD/THIRD-PARTY-NOTICES.md`);
            expect(links.license).toBe(DEFAULT_LICENSE);
        }
    });

    it('carries no commit in any address', () => {
        const links = publicSourceLinks({ sourceCodeUrl: 'https://gitlab.com/example/ca' });
        expect(links.sourceHref).toBe('https://gitlab.com/example/ca');
        expect(links.noticesHref).not.toMatch(/\/tree\/|[0-9a-f]{7,40}/);
    });
});
