import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * The diagrams of the documentation are inline SVG drawn with one shared set of pieces, each with
 * a label and a caption in words. The pages are not renderable from this React-free project, so
 * what is pinned here is their source: no drawing made of text is left in a page, every diagram
 * names what it shows twice (the label a screen reader reads, the caption everyone reads), the
 * shared pieces use the theme's variables, and the shared file, which the build puts in the
 * public shell, carries no documentation text.
 */
const REPO = resolve(__dirname, '../../../..');
const PAGES = resolve(REPO, 'modularca.docsui/src/pages');
/** A Windows checkout has CRLF; source-reading assertions compare on LF. */
const read = (path: string) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

const pages = readdirSync(PAGES).filter((f) => f.endsWith('.tsx')).map((f) => ({ name: f, source: read(resolve(PAGES, f)) }));
const shared = read(resolve(REPO, 'modularca.docsui/src/components/Diagrams.tsx'));

/** The opening tags of the diagrams of a page, each up to the end of its attributes. */
function diagramTags(source: string): string[] {
    const tags: string[] = [];
    for (const match of source.matchAll(/<(?:Diagram|Sequence)\s/g)) {
        const end = source.indexOf('caption={', match.index);
        tags.push(source.slice(match.index, end === -1 ? match.index + 400 : end + 9));
    }
    return tags;
}

describe('the diagrams of the documentation', () => {
    it('leaves no drawing made of text in a page', () => {
        for (const { name, source } of pages) {
            for (const block of source.matchAll(/<pre[^>]*>\{`([\s\S]*?)`\}<\/pre>/g)) {
                const text = block[1];
                // Box corners, box-drawing characters, and the arrows and lifelines of a text sequence.
                expect(text, `${name}: a box drawn with + and -`).not.toMatch(/\+-{3,}/);
                expect(text, `${name}: box-drawing characters`).not.toMatch(/[─│┌┐└┘├┤▼▲]/);
                expect(text, `${name}: an arrow drawn with dashes`).not.toMatch(/-{4,}>|<-{4,}/);
            }
        }
    });

    it('draws on the five architecture pages and the setup guide with the shared pieces', () => {
        const expected: Record<string, number> = {
            'AuthFlowDiagram.tsx': 3,
            'CaHierarchyDiagram.tsx': 2,
            'CertIssuanceFlow.tsx': 4,
            'ConfigLifecycle.tsx': 3,
            'SetupUiGuide.tsx': 1,
            'SpaceModelDiagram.tsx': 4,
        };
        for (const { name, source } of pages) {
            expect(diagramTags(source).length, name).toBe(expected[name] ?? 0);
            if (expected[name]) expect(source, name).toContain("from '../components/Diagrams'");
            // A page draws with the shared pieces and defines no svg of its own for a diagram.
            expect(source, `${name}: a marker of its own`).not.toContain('<marker');
        }
    });

    it('gives every diagram a label that says what it shows and a caption in words', () => {
        for (const { name, source } of pages) {
            for (const tag of diagramTags(source)) {
                const label = /label="([^"]+)"/.exec(tag)?.[1] ?? '';
                expect(label.split(/\s+/).length, `${name}: the label of a diagram`).toBeGreaterThanOrEqual(8);
                expect(tag, `${name}: a diagram without a caption`).toContain('caption={');
            }
        }
    });

    it('draws in the theme variables, never the faint ink, with one marker id per diagram', () => {
        expect(shared).toContain('role="img"');
        expect(shared).toContain('aria-label={label}');
        expect(shared).toContain('<figcaption');
        expect(shared).toContain('useId()');
        expect(shared).toContain('markerEnd={`url(#${arrow})`}');
        expect(shared).not.toContain('--ink-faint');
        const colors = [...shared.matchAll(/(?:fill|stroke)=(?:"([^"]+)"|\{([A-Z]+)\})/g)].map((m) => m[1] ?? m[2]);
        expect(colors.length).toBeGreaterThan(10);
        for (const color of colors) expect(color, color).toMatch(/^(none|var\(--[a-z-]+\)|INK|MUTED|LINE)$/);
        for (const hex of shared.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []) expect(hex, 'a literal color').toBe('');
    });

    it('keeps documentation text out of the shared file, which the build serves in the public shell', () => {
        // Text a reader would see is JSX text or a string attribute. The shared pieces have neither:
        // every title, label and caption is a prop the page passes.
        const code = shared.replace(/\/\*[\s\S]*?\*\//g, '');
        for (const text of code.matchAll(/>([^<>{}]+)</g)) {
            // What is left between tags is code that happens to hold comparison signs; a sentence
            // would be several words ending in a full stop.
            expect(text[1].trim(), 'JSX text in Diagrams.tsx').not.toMatch(/^[A-Z][a-z]+( [a-z]+){3,}.*\.$/);
        }
        expect(code).not.toMatch(/(?:title|sub|label|caption|text|note)="[^"]/);
    });
});
