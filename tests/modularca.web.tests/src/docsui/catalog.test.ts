import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    AUDIENCES, CONTENT_AUDIENCES, PAGES, READER_ID, SECTIONS,
    mayRead, navigationFor, pageAt, readableContent,
    type ContentId,
} from '@docsui/docs/catalog';
import { endpoints as allEndpoints } from '@docsui/data/endpoints';
import type { ApiEndpoint } from '@docsui/data/endpoints/types';

/**
 * The docs catalog: which content unit is for which audience, and the navigation built from it.
 * The server enforces the audiences (from the manifest the build writes out of this catalog), so
 * a page or an API reference part with no audience here would be a page nobody can load, and a
 * content module the catalog does not know would fail the build. These tests fail first.
 */
const DOCS = resolve(__dirname, '../../../../modularca.docsui');
/** A Windows checkout has CRLF; source-reading assertions compare on LF. */
const read = (...parts: string[]) => readFileSync(resolve(DOCS, ...parts), 'utf8').replace(/\r\n/g, '\n');

const contentModules = readdirSync(resolve(DOCS, 'src/content'))
    .filter((f) => /\.tsx?$/.test(f))
    .map((f) => f.replace(/\.tsx?$/, ''))
    .sort();
const catalogIds = Object.keys(CONTENT_AUDIENCES).sort();

const REQUESTER = ['requester'];
const AUDITOR = ['auditor', 'requester'];
const OPERATOR = ['operator', 'requester'];
const ADMINISTRATOR = ['administrator', 'operator', 'auditor', 'requester'];

/**
 * The API reference parts, by content id; each is a plain data module. Listed by hand because
 * this project has no bundler types for a glob import; a part missing here fails the first test
 * of the API section.
 */
const partModules: Record<string, () => Promise<{ endpoints: ApiEndpoint[] }>> = {
    'api-authentication': () => import('@docsui/content/api-authentication'),
    'api-certificates-self': () => import('@docsui/content/api-certificates-self'),
    'api-certificates-admin': () => import('@docsui/content/api-certificates-admin'),
    'api-certificate-requests-self': () => import('@docsui/content/api-certificate-requests-self'),
    'api-certificate-requests-admin': () => import('@docsui/content/api-certificate-requests-admin'),
    'api-ca-management': () => import('@docsui/content/api-ca-management'),
    'api-ssh-ca': () => import('@docsui/content/api-ssh-ca'),
    'api-profiles': () => import('@docsui/content/api-profiles'),
    'api-groups-permissions': () => import('@docsui/content/api-groups-permissions'),
    'api-users-accounts': () => import('@docsui/content/api-users-accounts'),
    'api-audit-compliance': () => import('@docsui/content/api-audit-compliance'),
    'api-protocols': () => import('@docsui/content/api-protocols'),
    'api-integration': () => import('@docsui/content/api-integration'),
    'api-system': () => import('@docsui/content/api-system'),
    'api-setup': () => import('@docsui/content/api-setup'),
    'api-public': () => import('@docsui/content/api-public'),
};
const loadPart = (id: string) => partModules[id]();

const labels = (audiences: string[]) => navigationFor(audiences).flatMap((s) => s.items.map((i) => i.label));

describe('docs catalog: every content unit has an audience', () => {
    it('lists exactly the modules in src/content', () => {
        expect(catalogIds).toEqual(contentModules);
    });

    it('gives every unit at least one known audience and no unknown one', () => {
        for (const [id, audiences] of Object.entries(CONTENT_AUDIENCES)) {
            expect(audiences.length, id).toBeGreaterThan(0);
            for (const a of audiences) expect(AUDIENCES, id).toContain(a);
        }
    });

    it('lets an administrator read everything', () => {
        for (const id of catalogIds) expect(CONTENT_AUDIENCES[id as ContentId], id).toContain('administrator');
    });

    it('serves the reader to every signed-in account, since it carries the navigation', () => {
        expect([...CONTENT_AUDIENCES[READER_ID]].sort()).toEqual([...AUDIENCES].sort());
    });

    it('puts every unit but the reader on a page, and every page on units that exist', () => {
        const used = new Set<string>();
        for (const page of PAGES) {
            expect(page.content.length, page.route).toBeGreaterThan(0);
            for (const id of page.content) {
                expect(catalogIds, page.route).toContain(id);
                used.add(id);
            }
            expect(SECTIONS.map((s) => s.id)).toContain(page.section);
        }
        expect([...used, READER_ID].sort()).toEqual(catalogIds);
        expect(new Set(PAGES.map((p) => p.route)).size).toBe(PAGES.length);
    });

    it('keeps API parts and pages apart by kind', () => {
        for (const page of PAGES) {
            for (const id of page.content) {
                expect(id.startsWith('api-'), `${page.route} ${id}`).toBe(page.kind === 'api');
            }
        }
    });
});

describe('docs catalog: the API reference is split into parts without losing an endpoint', () => {
    it('puts every endpoint of the reference in exactly one part', async () => {
        expect(Object.keys(partModules).sort()).toEqual(catalogIds.filter((i) => i.startsWith('api-')));
        const seen = new Map<ApiEndpoint, string>();
        for (const id of catalogIds.filter((i) => i.startsWith('api-'))) {
            const part = await loadPart(id);
            expect(part.endpoints.length, id).toBeGreaterThan(0);
            for (const endpoint of part.endpoints) {
                expect(seen.get(endpoint), `${endpoint.method} ${endpoint.path} is in two parts`).toBeUndefined();
                seen.set(endpoint, id);
            }
        }
        const missing = allEndpoints.filter((e) => !seen.has(e)).map((e) => `${e.category}: ${e.method} ${e.path}`);
        expect(missing).toEqual([]);
        expect(seen.size).toBe(allEndpoints.length);
    });

    it('keeps what an account does for itself apart from what an operator does for others', async () => {
        for (const [self, admin] of [
            ['api-certificates-self', 'api-certificates-admin'],
            ['api-certificate-requests-self', 'api-certificate-requests-admin'],
        ] as const) {
            const own = await loadPart(self);
            const others = await loadPart(admin);
            expect(own.endpoints.every((e) => e.category.startsWith('User '))).toBe(true);
            expect(others.endpoints.every((e) => e.category.startsWith('Admin '))).toBe(true);
            expect(mayRead(self, REQUESTER)).toBe(true);
            expect(mayRead(admin, REQUESTER)).toBe(false);
            expect(mayRead(admin, AUDITOR)).toBe(false);
            expect(mayRead(admin, OPERATOR)).toBe(true);
        }
    });
});

describe('docs catalog: the navigation shows only what the account may read', () => {
    it('shows a requester the self-service pages', () => {
        expect(labels(REQUESTER)).toEqual([
            'Overview', 'Quick Start',
            'Authentication', 'Certificates', 'Certificate Requests',
            'User UI',
            'Certificate Issuance',
        ]);
    });

    it('adds the audit trail and the architecture for an auditor', () => {
        expect(labels(AUDITOR)).toEqual([
            'Overview', 'Quick Start',
            'Authentication', 'Certificates', 'Certificate Requests', 'Audit & Compliance',
            'User UI',
            'Auth Flow', 'Certificate Issuance', 'CA Hierarchy', 'Space Model',
        ]);
    });

    it('adds the operating pages and the architecture for an operator', () => {
        expect(labels(OPERATOR)).toEqual([
            'Overview', 'Quick Start', 'Quick Start: self-service',
            'Authentication', 'Certificates', 'Certificate Requests', 'CA Management', 'Profiles', 'Protocols',
            'Management Console', 'User UI',
            'Auth Flow', 'Certificate Issuance', 'CA Hierarchy', 'Space Model',
        ]);
    });

    it('keeps the audit trail from an operator, who cannot read the audit log', () => {
        expect(labels(OPERATOR)).not.toContain('Audit & Compliance');
    });

    it('shows an administrator every listed page', () => {
        expect(labels(ADMINISTRATOR)).toEqual(PAGES.filter((p) => !p.hidden).map((p) => p.label));
    });

    it('shows nothing to an account with no audience, and ignores an unknown one', () => {
        expect(navigationFor([])).toEqual([]);
        expect(navigationFor(['root'])).toEqual([]);
    });

    it('never lists a page the account cannot read', () => {
        for (const audiences of [REQUESTER, AUDITOR, OPERATOR, ADMINISTRATOR]) {
            for (const section of navigationFor(audiences)) {
                for (const item of section.items) {
                    expect(readableContent(pageAt(item.to)!, audiences).length, item.to).toBeGreaterThan(0);
                }
            }
        }
    });
});

describe('docs catalog: one address for both Quick Starts', () => {
    const quickStart = pageAt('/quick-start')!;

    it('shows the administrator\'s Quick Start to an account that may read it', () => {
        expect(readableContent(quickStart, OPERATOR)).toEqual(['quick-start']);
        expect(readableContent(quickStart, ADMINISTRATOR)).toEqual(['quick-start']);
    });

    it('shows the self-service one to every other account', () => {
        expect(readableContent(quickStart, REQUESTER)).toEqual(['quick-start-self']);
        expect(readableContent(quickStart, AUDITOR)).toEqual(['quick-start-self']);
    });

    it('lists the self-service one separately only beside the administrator\'s', () => {
        expect(labels(REQUESTER).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start']);
        expect(labels(ADMINISTRATOR).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start', 'Quick Start: self-service']);
        expect(readableContent(pageAt('/quick-start/self-service')!, ADMINISTRATOR)).toEqual(['quick-start-self']);
    });

    it('is where the console\'s tours and its book icon point', () => {
        const tours = readFileSync(resolve(DOCS, '../modularca.adminui/src/tours/tourDefinitions.ts'), 'utf8');
        const links = [...tours.matchAll(/['"`]\/docs(\/[a-z/-]*)['"`]/g)].map((m) => m[1]);
        expect(links.length).toBeGreaterThan(0);
        for (const link of links) expect(pageAt(link), link).toBeDefined();
        // The book icon opens /docs/, which the reader sends to the overview: a page for everyone.
        expect(readableContent(pageAt('/overview')!, REQUESTER)).toEqual(['overview']);
    });
});

describe('docs catalog: a page outside the account\'s audiences', () => {
    it('has no readable content, which is what makes its address show "not available"', () => {
        expect(readableContent(pageAt('/api/system')!, OPERATOR)).toEqual([]);
        expect(readableContent(pageAt('/ui/admin')!, REQUESTER)).toEqual([]);
        expect(readableContent(pageAt('/architecture/config-lifecycle')!, AUDITOR)).toEqual([]);
    });

    it('resolves an address with a trailing slash and knows no other', () => {
        expect(pageAt('/quick-start/')?.route).toBe('/quick-start');
        expect(pageAt('/nowhere')).toBeUndefined();
    });
});

describe('docs shell: served to anyone, so it holds no documentation', () => {
    const shell = ['src/main.tsx', 'src/App.tsx', 'src/sessionGate.ts', 'src/docsSession.ts', 'src/components/ErrorBoundary.tsx'];

    it('imports no page, data, catalog or content module, except the reader, lazily', () => {
        for (const file of shell) {
            const source = read(file);
            const staticImports = [...source.matchAll(/^\s*import\s[^;]*?from\s+'([^']+)'/gm)].map((m) => m[1]);
            for (const target of staticImports) {
                expect(target, `${file} imports ${target}`).not.toMatch(/\/(pages|data|docs|content)\//);
                expect(target, `${file} imports ${target}`).not.toMatch(/react-router/);
            }
        }
        const app = read('src/App.tsx');
        expect([...app.matchAll(/import\('([^']+)'\)/g)].map((m) => m[1])).toEqual(['./content/reader']);
    });

    it('asks for the ticket with the session\'s Bearer token and never reads the cookie', () => {
        const app = read('src/App.tsx');
        expect(app).toContain("'/api/v1/me/docs-session'");
        for (const file of shell) expect(read(file), file).not.toMatch(/document\.cookie/);
    });

    it('names every page the reader routes from the catalog, so no page text is in the reader', () => {
        const reader = read('src/content/reader.tsx');
        const imports = [...reader.matchAll(/from\s+'([^']+)'/g)].map((m) => m[1]);
        for (const target of imports) expect(target).not.toMatch(/\/(pages|data)\//);
        expect(reader).toContain("import.meta.glob(['./*.{ts,tsx}', '!./reader.tsx'])");
    });
});
