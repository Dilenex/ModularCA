import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { pathSegments } from '@docsui/components/apiReference';

const card = readFileSync(fileURLToPath(new URL('../../../../modularca.docsui/src/components/EndpointCard.tsx', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');

/**
 * The API reference's collapsed card: the path is what a reader scans for, so it is always
 * readable whole. It takes the width it needs and the summary truncates beside it; where the row
 * cannot hold it, it goes on a line of its own under the method badge and breaks only before a "/".
 */
describe('the path in a collapsed endpoint card', () => {
    it('is split before each "/" and nowhere else, losing nothing', () => {
        expect(pathSegments('/api/v1/admin/post-quantum/readiness')).toEqual(['/api', '/v1', '/admin', '/post-quantum', '/readiness']);
        expect(pathSegments('/api/v1/admin/users/{id}/badges')).toEqual(['/api', '/v1', '/admin', '/users', '/{id}', '/badges']);
        expect(pathSegments('/')).toEqual(['/']);
        for (const path of ['/api/v1/admin/certificate-authorities/{caId}/crl-schedules/{scheduleId}', '/.well-known/est/cacerts', 'relative/path'])
            expect(pathSegments(path).join('')).toBe(path);
    });

    it('is never cut off: no truncation on the path, each segment unbroken, a break opportunity only between segments', () => {
        const start = card.indexOf('<code className={`data-mono text-ink max-w-full');
        const path = card.slice(start, card.indexOf('</code>', start));
        expect(path).not.toContain('truncate');
        expect(path).toContain('{pathSegments(operation.path).map((segment, i) => (');
        expect(path).toContain('<Fragment key={i}>{i > 0 && <wbr />}<span className="whitespace-nowrap">{segment}</span></Fragment>');
    });

    it('lets the summary give way, wraps the row, and keeps the badges at the right of the first line', () => {
        expect(card).toContain('className="relative w-full text-left px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 cursor-pointer"');
        expect(card).toContain('<span className="hidden sm:block flex-1 basis-0 min-w-0 text-sm text-ink-muted truncate">');
        // The visible badges sit at the first line's right; an invisible copy holds their room in the flow.
        expect(card).toContain('<span className="absolute right-4 top-3 h-5 flex items-center gap-1.5">');
        expect(card).toContain('<span aria-hidden="true" className="invisible h-0 ml-auto shrink-0 flex items-center gap-1.5 overflow-hidden">');
        // On a phone the summary is still read under the header.
        expect(card).toContain('<p className="sm:hidden px-4 pb-2 text-sm text-ink-muted">');
    });
});
