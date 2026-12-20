import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Capabilities, type Capability } from '@shared/generated';
import type { EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, gateAllows } from '@adminui/scope';
import { CONTENT_AUDIENCES, type ContentId } from '@docsui/docs/catalog';

/**
 * The Management Console guide is split into content units by who opens the console pages each
 * describes, so the server's gate keeps an operator or an auditor from the sections about pages
 * they cannot open. Who opens which page is the console's own rule (its navigation and gates), so
 * it is read from there and from the server's role templates, and each part's sections are checked
 * against it. The pages are not renderable here (this project has no React), so the parts are read
 * as source: a section's title is its <h2>, and its place is its `order`.
 */

const REPO = resolve(__dirname, '../../../..');
const read = (path: string) => readFileSync(resolve(REPO, path), 'utf8').replace(/\r\n/g, '\n');

/** Each part of the guide: its content unit and its page module. */
const PARTS: Record<string, string> = {
    'ui-console': 'modularca.docsui/src/pages/ConsoleGuide.tsx',
    'ui-console-operators': 'modularca.docsui/src/pages/ConsoleGuideOperators.tsx',
    'ui-console-auditors': 'modularca.docsui/src/pages/ConsoleGuideAuditors.tsx',
    'ui-console-administrators': 'modularca.docsui/src/pages/AdminUiGuide.tsx',
};

const decode = (text: string) => text.replace(/&amp;/g, '&').replace(/&apos;/g, "'").trim();

/** The section titles of a part, from its <h2> headings. */
function titlesOf(source: string): string[] {
    return [...source.matchAll(/<h2 className="[^"]*">\s*([^<{]+?)\s*<\/h2>/g)].map((m) => decode(m[1]));
}

/** The `order` of each section a part exports. */
function ordersOf(source: string): number[] {
    const list = source.slice(source.indexOf('export const sections'));
    return [...list.matchAll(/\{ order: (\d+), Section: \w+ \}/g)].map((m) => Number(m[1]));
}

/** A role template as ModularCA.Shared declares it. */
function template(name: string): Capability[] {
    const source = read('ModularCA.Shared/Authorization/Capabilities.cs');
    const body = new RegExp(`${name}\\s*=\\s*new\\[\\]\\s*\\{([^}]*)\\}`).exec(source)?.[1];
    expect(body, name).toBeDefined();
    return body!.split(/[\s,]+/).filter(Boolean).map((n) => (Capabilities as Record<string, Capability>)[n]);
}

/** A holder of `caps` at system scope. */
const atSystem = (caps: Capability[]): EffectiveCapabilities => ({ system: caps, cas: [], spaces: [] });

afterEach(() => vi.unstubAllGlobals());

/** The management console's menu entries `caps` opens at system scope. */
async function menuOf(caps: Capability[]): Promise<Set<string>> {
    vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
    const { adminNavSections } = await import('@adminui/nav');
    return new Set(adminNavSections.flatMap((s) => s.items).filter((i) => gateAllows(atSystem(caps), i.gate, ALL_SCOPE)).map((i) => i.name));
}

async function allMenu(): Promise<string[]> {
    vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
    const { adminNavSections } = await import('@adminui/nav');
    return adminNavSections.flatMap((s) => s.items).map((i) => i.name);
}

describe('the Management Console guide, by audience', () => {
    it('has one module for each part the catalog lists, each exporting its sections', () => {
        expect(Object.keys(PARTS).sort()).toEqual(Object.keys(CONTENT_AUDIENCES).filter((id) => id.startsWith('ui-console')).sort());
        for (const [id, file] of Object.entries(PARTS)) {
            expect(read(`modularca.docsui/src/content/${id}.tsx`)).toContain(`export { sections } from '../pages/${file.split('/').pop()!.replace('.tsx', '')}';`);
            expect(ordersOf(read(file)).length, id).toBeGreaterThan(0);
        }
    });

    it('places every section at an order of its own, so the merged page has one order', () => {
        const orders = Object.values(PARTS).flatMap((f) => ordersOf(read(f)));
        expect(new Set(orders).size).toBe(orders.length);
        // The title of the page is the first section of the part every console reader reads.
        expect(Math.min(...ordersOf(read(PARTS['ui-console'])))).toBe(Math.min(...orders));
    });

    it('describes every page of the console\'s menu in exactly one part', async () => {
        const titles = Object.values(PARTS).flatMap((f) => titlesOf(read(f)));
        for (const page of await allMenu()) {
            expect(titles.filter((t) => t === page), page).toHaveLength(1);
        }
    });

    it('puts each page in the part of exactly the audiences whose role opens it', async () => {
        const opens: Record<string, Set<string>> = {
            // The Administrator template is every capability (AdministratorTemplate = All).
            administrator: await menuOf(Object.values(Capabilities) as Capability[]),
            operator: await menuOf(template('OperatorTemplate')),
            auditor: await menuOf(template('AuditorTemplate')),
        };
        const menu = new Set(await allMenu());
        for (const [id, file] of Object.entries(PARTS)) {
            const audiences = CONTENT_AUDIENCES[id as ContentId] as readonly string[];
            for (const title of titlesOf(read(file)).filter((t) => menu.has(t))) {
                for (const audience of ['administrator', 'operator', 'auditor']) {
                    expect(audiences.includes(audience), `${title} (${id}) for ${audience}`).toBe(opens[audience].has(title));
                }
            }
        }
    });

    it('gives the part every console reader reads to administrators, operators and auditors, and to no requester', () => {
        expect([...CONTENT_AUDIENCES['ui-console']].sort()).toEqual(['administrator', 'auditor', 'operator']);
        for (const id of Object.keys(PARTS)) expect(CONTENT_AUDIENCES[id as ContentId], id).not.toContain('requester');
    });
});
