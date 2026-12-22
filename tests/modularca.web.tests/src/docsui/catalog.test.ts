import { describe, expect, it, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    AUDIENCES, CONTENT_AUDIENCES, PAGES, READER_ID, SECTIONS,
    mayRead, navigationFor, pageAt, readableContent,
    type ContentId,
} from '@docsui/docs/catalog';
import type { ApiReferenceUnit } from '@docsui/components/apiReference';

// These tests load every part of the API reference, which is over a megabyte of JSON.
vi.setConfig({ testTimeout: 30_000 });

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
 * The API reference parts, by content id; each exports its generated JSON. Listed by hand because
 * this project has no bundler types for a glob import; a part missing here fails the first test
 * of the API section.
 */
const partModules: Record<string, () => Promise<{ reference: ApiReferenceUnit }>> = {
    'api-authentication': () => import('@docsui/content/api-authentication'),
    'api-certificates-self': () => import('@docsui/content/api-certificates-self'),
    'api-certificates-admin': () => import('@docsui/content/api-certificates-admin'),
    'api-certificates-admin-administrators': () => import('@docsui/content/api-certificates-admin-administrators'),
    'api-certificate-requests-self': () => import('@docsui/content/api-certificate-requests-self'),
    'api-certificate-requests-admin': () => import('@docsui/content/api-certificate-requests-admin'),
    'api-certificate-requests-admin-administrators': () => import('@docsui/content/api-certificate-requests-admin-administrators'),
    'api-ca-management-self': () => import('@docsui/content/api-ca-management-self'),
    'api-ca-management': () => import('@docsui/content/api-ca-management'),
    'api-ca-management-administrators': () => import('@docsui/content/api-ca-management-administrators'),
    'api-ssh-ca-self': () => import('@docsui/content/api-ssh-ca-self'),
    'api-ssh-ca': () => import('@docsui/content/api-ssh-ca'),
    'api-profiles': () => import('@docsui/content/api-profiles'),
    'api-profiles-administrators': () => import('@docsui/content/api-profiles-administrators'),
    'api-groups-permissions-self': () => import('@docsui/content/api-groups-permissions-self'),
    'api-groups-permissions': () => import('@docsui/content/api-groups-permissions'),
    'api-users-accounts': () => import('@docsui/content/api-users-accounts'),
    'api-audit-compliance': () => import('@docsui/content/api-audit-compliance'),
    'api-audit-compliance-administrators': () => import('@docsui/content/api-audit-compliance-administrators'),
    'api-protocols': () => import('@docsui/content/api-protocols'),
    'api-protocols-administrators': () => import('@docsui/content/api-protocols-administrators'),
    'api-integration': () => import('@docsui/content/api-integration'),
    'api-system-self': () => import('@docsui/content/api-system-self'),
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

    it('keeps API parts, guide parts and pages apart by kind', () => {
        for (const page of PAGES) {
            for (const id of page.content) {
                expect(id.startsWith('api-'), `${page.route} ${id}`).toBe(page.kind === 'api');
                expect(id.startsWith('ui-console'), `${page.route} ${id}`).toBe(page.kind === 'guide');
            }
        }
    });
});

describe('docs catalog: the API reference is split into parts without losing an endpoint', () => {
    const generated = resolve(DOCS, 'src/data/api-reference');

    it('gives every part its own generated file, and no other', () => {
        expect(Object.keys(partModules).sort()).toEqual(catalogIds.filter((i) => i.startsWith('api-')));
        const files = readdirSync(generated).filter((f) => f.endsWith('.json')).map((f) => f.replace(/\.json$/, '')).sort();
        expect(files).toEqual(catalogIds.filter((i) => i.startsWith('api-')));
        for (const id of files) {
            expect(read('src/content', `${id}.ts`)).toContain(`import unit from '../data/api-reference/${id}.json';`);
        }
    });

    it('puts every endpoint of the reference in exactly one part', async () => {
        const seen = new Map<string, string>();
        let total = 0;
        for (const id of catalogIds.filter((i) => i.startsWith('api-'))) {
            const part = await loadPart(id);
            expect(part.reference.operations.length, id).toBeGreaterThan(0);
            for (const op of part.reference.operations) {
                const key = `${op.method} ${op.path}`;
                expect(seen.get(key), `${key} is in ${seen.get(key)} and ${id}`).toBeUndefined();
                seen.set(key, id);
                total++;
            }
        }
        expect(seen.size).toBe(total);
        expect(total).toBeGreaterThan(600);
    });

    it('gives each part the schemas its operations use, and no other part\'s', async () => {
        for (const id of catalogIds.filter((i) => i.startsWith('api-'))) {
            const { reference } = await loadPart(id);
            const text = JSON.stringify(reference.operations);
            for (const name of Object.keys(reference.schemas)) {
                const used = text.includes(`"ref":${JSON.stringify(name)}`)
                    || Object.values(reference.schemas).some((s) => JSON.stringify(s).includes(`"ref":${JSON.stringify(name)}`));
                expect(used, `${id} carries the schema ${name}, which nothing of it uses`).toBe(true);
            }
        }
    });

    it('keeps what an account does for itself apart from what an operator does for others', async () => {
        for (const [self, admin] of [
            ['api-certificates-self', 'api-certificates-admin'],
            ['api-certificate-requests-self', 'api-certificate-requests-admin'],
        ] as const) {
            const own = await loadPart(self);
            const others = await loadPart(admin);
            expect(own.reference.operations.every((e) => e.category === 'User')).toBe(true);
            expect(others.reference.operations.every((e) => e.category === 'Admin')).toBe(true);
            expect(mayRead(self, REQUESTER)).toBe(true);
            expect(mayRead(admin, REQUESTER)).toBe(false);
            expect(mayRead(admin, AUDITOR)).toBe(false);
            expect(mayRead(admin, OPERATOR)).toBe(true);
        }
    });

    it('gives every account the CA management and system reads any signed-in account may make, and nothing more from those pages', async () => {
        for (const [self, wider] of [['api-ca-management-self', 'api-ca-management'], ['api-system-self', 'api-system']] as const) {
            const own = await loadPart(self);
            for (const audiences of [REQUESTER, AUDITOR, OPERATOR, ADMINISTRATOR]) expect(mayRead(self, audiences), self).toBe(true);
            expect(mayRead(wider, REQUESTER), wider).toBe(false);
            expect(mayRead(wider, AUDITOR), wider).toBe(false);
            expect(own.reference.operations.every((e) => e.access?.access === 'signed-in'), self).toBe(true);
        }
        expect((await loadPart('api-ca-management-self')).reference.operations.map((e) => `${e.method} ${e.path}`).sort())
            .toEqual(['GET /api/v1/admin/authorities/key-defaults', 'GET /api/v1/admin/ceremonies']);
        expect((await loadPart('api-system-self')).reference.operations.map((e) => `${e.method} ${e.path}`).sort())
            .toEqual(['GET /api/v1/admin/instance-mode', 'GET /api/v1/version']);
    });

    it('gives a requester the SSH and group operations they may call, and keeps the administrators\' parts from them', async () => {
        for (const [self, admin] of [['api-ssh-ca-self', 'api-ssh-ca'], ['api-groups-permissions-self', 'api-groups-permissions']] as const) {
            const own = await loadPart(self);
            expect(own.reference.operations.every((e) => e.category === 'User'), self).toBe(true);
            expect(mayRead(self, REQUESTER), self).toBe(true);
            expect(mayRead(admin, REQUESTER), admin).toBe(false);
            expect(mayRead(admin, OPERATOR), admin).toBe(false);
            expect((await loadPart(admin)).reference.operations.some((e) => e.category === 'User'), admin).toBe(false);
        }
    });
});

describe('docs catalog: an administrator\'s part beside a page\'s other parts', () => {
    /** Each page with an administrator's part: its route, and the parts each audience is shown. */
    const PAGES_WITH_ADMIN_PART: [string, string[], string[], string[]][] = [
        // route, operator's parts, auditor's parts, administrator's extra part
        ['/api/certificates', ['api-certificates-self', 'api-certificates-admin'], ['api-certificates-self'], ['api-certificates-admin-administrators']],
        ['/api/certificate-requests', ['api-certificate-requests-self', 'api-certificate-requests-admin'], ['api-certificate-requests-self'], ['api-certificate-requests-admin-administrators']],
        ['/api/ca-management', ['api-ca-management-self', 'api-ca-management'], ['api-ca-management-self'], ['api-ca-management-administrators']],
        ['/api/profiles', ['api-profiles'], [], ['api-profiles-administrators']],
        ['/api/audit-compliance', [], ['api-audit-compliance'], ['api-audit-compliance-administrators']],
        ['/api/protocols', ['api-protocols'], [], ['api-protocols-administrators']],
    ];

    it('gives every "-administrators" part to administrators alone, on the page of the part it sits beside', () => {
        const parts = catalogIds.filter((id) => id.startsWith('api-') && id.endsWith('-administrators'));
        expect(parts.sort()).toEqual(PAGES_WITH_ADMIN_PART.map(([, , , extra]) => extra[0]).sort());
        for (const id of parts) {
            expect([...CONTENT_AUDIENCES[id as ContentId]], id).toEqual(['administrator']);
            for (const audiences of [REQUESTER, AUDITOR, OPERATOR]) expect(mayRead(id as ContentId, audiences), id).toBe(false);
            const page = PAGES.find((p) => p.content.includes(id as ContentId))!;
            expect(page.content.indexOf(id as ContentId), id).toBe(page.content.length - 1);
            expect(page.content).toContain(id.replace(/-administrators$/, ''));
        }
    });

    it('shows an operator and an auditor the page without it, and an administrator the page with it', () => {
        for (const [route, operator, auditor, extra] of PAGES_WITH_ADMIN_PART) {
            const page = pageAt(route)!;
            expect(readableContent(page, OPERATOR), route).toEqual(operator);
            expect(readableContent(page, AUDITOR), route).toEqual(auditor);
            expect(readableContent(page, ADMINISTRATOR), route).toEqual([...page.content.filter((id) => !extra.includes(id)), ...extra]);
        }
    });

    it('lists nothing an administrator\'s part holds in a part an operator or auditor reads', async () => {
        for (const [, operator, auditor, extra] of PAGES_WITH_ADMIN_PART) {
            const wider = new Set<string>();
            for (const id of [...operator, ...auditor]) for (const op of (await loadPart(id)).reference.operations) wider.add(`${op.method} ${op.path}`);
            const admin = (await loadPart(extra[0])).reference;
            expect(admin.operations.length, extra[0]).toBeGreaterThan(0);
            for (const op of admin.operations) expect(wider.has(`${op.method} ${op.path}`), `${op.method} ${op.path}`).toBe(false);
            expect(admin.operations.every((op) => op.category === 'Admin'), extra[0]).toBe(true);
        }
    });
});

describe('docs catalog: the navigation shows only what the account may read', () => {
    it('shows a requester the self-service pages', () => {
        expect(labels(REQUESTER)).toEqual([
            'Overview', 'Quick Start',
            'Authentication', 'Certificates', 'Certificate Requests', 'CA Management', 'SSH CA', 'Groups & Permissions', 'System',
            'Self-Service',
            'Certificate Issuance',
        ]);
    });

    it('adds the audit trail, the console guide and the architecture for an auditor', () => {
        expect(labels(AUDITOR)).toEqual([
            'Overview', 'Quick Start', 'Quick Start: self-service',
            'Authentication', 'Certificates', 'Certificate Requests', 'CA Management', 'SSH CA', 'Groups & Permissions', 'Audit & Compliance', 'System',
            'Management Console', 'Self-Service',
            'Authentication Flow', 'Certificate Issuance', 'CA Hierarchy', 'Space Model',
        ]);
    });

    it('adds the operating pages and the architecture for an operator', () => {
        expect(labels(OPERATOR)).toEqual([
            'Overview', 'Quick Start', 'Quick Start: self-service',
            'Authentication', 'Certificates', 'Certificate Requests', 'CA Management', 'SSH CA', 'Profiles', 'Groups & Permissions', 'Protocols', 'System',
            'Management Console', 'Self-Service', 'Public Pages',
            'Authentication Flow', 'Certificate Issuance', 'CA Hierarchy', 'Space Model',
        ]);
    });

    it('keeps the administrators\' pages from an operator and an auditor', () => {
        for (const audiences of [OPERATOR, AUDITOR]) {
            for (const label of ["What's New in 0.5.0", 'Setup Wizard', 'Configuration Lifecycle', 'Quick Start: operator']) {
                expect(labels(audiences), label).not.toContain(label);
            }
        }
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

describe('docs catalog: one address for the four Quick Starts', () => {
    const quickStart = pageAt('/quick-start')!;

    it('shows the administrator\'s Quick Start to an administrator alone', () => {
        expect(readableContent(quickStart, ADMINISTRATOR)).toEqual(['quick-start']);
        expect([...CONTENT_AUDIENCES['quick-start']]).toEqual(['administrator']);
    });

    it('shows the operator\'s Quick Start to an operator', () => {
        expect(readableContent(quickStart, OPERATOR)).toEqual(['quick-start-operator']);
        expect(readableContent(quickStart, ['operator', 'auditor', 'requester'])).toEqual(['quick-start-operator']);
    });

    it('shows the auditor\'s Quick Start to an auditor, gated as the operator\'s is', () => {
        expect(readableContent(quickStart, AUDITOR)).toEqual(['quick-start-auditor']);
        expect([...CONTENT_AUDIENCES['quick-start-auditor']]).toEqual(['administrator', 'auditor']);
        expect(readableContent(pageAt('/quick-start/auditor')!, REQUESTER)).toEqual([]);
        expect(readableContent(pageAt('/quick-start/auditor')!, OPERATOR)).toEqual([]);
    });

    it('shows the self-service one to every other account', () => {
        expect(readableContent(quickStart, REQUESTER)).toEqual(['quick-start-self']);
    });

    it('has a content unit of its own for the auditor\'s, not text in the reader', () => {
        const unit = readFileSync(resolve(DOCS, 'src/content/quick-start-auditor.tsx'), 'utf8');
        expect(unit).toContain("from '../pages/QuickStartAuditor'");
        const page = readFileSync(resolve(DOCS, 'src/pages/QuickStartAuditor.tsx'), 'utf8');
        expect(page).toContain('Quick Start: auditor');
        expect(page).toContain('Audit Logs');
    });

    it('lists the others separately only beside a different Quick Start', () => {
        expect(labels(REQUESTER).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start']);
        expect(labels(OPERATOR).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start', 'Quick Start: self-service']);
        expect(labels(AUDITOR).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start', 'Quick Start: self-service']);
        expect(labels(ADMINISTRATOR).filter((l) => l.startsWith('Quick Start'))).toEqual(['Quick Start', 'Quick Start: operator', 'Quick Start: auditor', 'Quick Start: self-service']);
        expect(readableContent(pageAt('/quick-start/auditor')!, ADMINISTRATOR)).toEqual(['quick-start-auditor']);
        expect(readableContent(pageAt('/quick-start/self-service')!, ADMINISTRATOR)).toEqual(['quick-start-self']);
        expect(readableContent(pageAt('/quick-start/operator')!, ADMINISTRATOR)).toEqual(['quick-start-operator']);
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

describe('docs catalog: the Management Console guide, in parts by audience', () => {
    const guide = pageAt('/ui/admin')!;

    it('is a guide of four parts', () => {
        expect(guide.kind).toBe('guide');
        expect(guide.content).toEqual(['ui-console', 'ui-console-operators', 'ui-console-auditors', 'ui-console-administrators']);
    });

    it('gives each audience the parts for the console pages it opens, and no other', () => {
        expect(readableContent(guide, REQUESTER)).toEqual([]);
        expect(readableContent(guide, AUDITOR)).toEqual(['ui-console', 'ui-console-auditors']);
        expect(readableContent(guide, OPERATOR)).toEqual(['ui-console', 'ui-console-operators']);
        expect(readableContent(guide, ['operator', 'auditor', 'requester'])).toEqual(['ui-console', 'ui-console-operators', 'ui-console-auditors']);
        expect(readableContent(guide, ADMINISTRATOR)).toEqual(guide.content);
    });
});

describe('docs catalog: a page outside the account\'s audiences', () => {
    it('has no readable content, which is what makes its address show "not available"', () => {
        expect(readableContent(pageAt('/api/setup')!, OPERATOR)).toEqual([]);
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
