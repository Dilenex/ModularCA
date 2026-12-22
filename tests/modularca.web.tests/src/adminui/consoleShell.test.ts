import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Capabilities, type Capability } from '@shared/generated';
import { consoleCas, spacesOf, type CaCapabilities, type EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, caDisplayName, caScope, canScopeToAll, defaultScope, gateAllows, parseScope, scopeLabel, soleScopeCa } from '@adminui/scope';
import { recordSearches, searchPlaceholder } from '@adminui/search';
import { timeZoneNote, utcOffsetText } from '@adminui/timeZoneNote';

/**
 * The console's shell as a non-administrator meets it: the console's own name, the sidebar
 * section an operator's Ceremonies sits in, the scope control for someone who can see one CA,
 * the search box's promise, the Events bar, and the footer's statement of the time zone.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

/** The Operator template as ModularCA.Shared declares it. */
function operatorTemplate(): Capability[] {
    const body = /OperatorTemplate\s*=\s*new\[\]\s*\{([^}]*)\}/.exec(read('ModularCA.Shared/Authorization/Capabilities.cs'))?.[1];
    expect(body).toBeDefined();
    return body!.split(/[\s,]+/).filter(Boolean).map((name) => (Capabilities as Record<string, Capability>)[name]);
}

const ca = (id: string, name: string, spaceId: string | null, capabilities: Capability[]): CaCapabilities => ({
    id, label: id, name, isSshCa: false, spaceId, spaceName: spaceId ? 'Test Lab' : '', spaceSlug: spaceId ? 'lab' : '', capabilities,
});

/** A system administrator: every capability at system scope. */
const administrator: EffectiveCapabilities = {
    system: Object.values(Capabilities) as Capability[], cas: [ca('lab-root-ca', 'Lab Root CA', 's1', Object.values(Capabilities) as Capability[])], spaces: [],
};

/** An operator of one CA, as the owner reviewed the console. */
const oneCaOperator: EffectiveCapabilities = {
    system: [], cas: [ca('lab-root-ca', 'Lab Root CA', 's1', operatorTemplate())], spaces: [],
};

afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
});

async function loadUnder(pathname: string) {
    // portal.ts reads the address the bundle was loaded under when it is first imported.
    vi.stubGlobal('window', { location: { pathname, search: '' } });
    return {
        portal: await import('@adminui/portal'),
        nav: await import('@adminui/nav'),
    };
}

describe('the console name', () => {
    it('is Management Console on the console side for every viewer, and Self-Service on the other', async () => {
        expect((await loadUnder('/admin/dashboard')).portal.PORTAL_LABEL).toBe('Management Console');
        vi.resetModules();
        expect((await loadUnder('/user/dashboard')).portal.PORTAL_LABEL).toBe('Self-Service');
    });

    it('is what the wordmark shows, once: the top bar does not say it again', () => {
        expect(read('modularca.adminui/src/components/Layout.tsx')).toContain('<p className="text-xs text-ink-muted">{PORTAL_LABEL}</p>');
        expect(read('modularca.adminui/src/components/TopBar.tsx')).not.toContain('PORTAL_LABEL');
    });
});

describe('the Approvals and Administration sections', () => {
    it('put Ceremonies under Approvals for an operator, as for every account that has it', async () => {
        const { nav } = await loadUnder('/admin/dashboard');
        const scope = defaultScope(oneCaOperator);
        const sections = nav.visibleNavSections(nav.adminNavSections, (i) => gateAllows(oneCaOperator, i.gate, scope));
        const last = sections[sections.length - 1];
        expect(last.title).toBe(nav.APPROVALS_SECTION_TITLE);
        expect(last.items.map((i) => i.name)).toEqual(['Ceremonies']);
        expect(sections.map((s) => s.title)).not.toContain('Administration');
    });

    it('keep Ceremonies under Approvals beside administrator pages: no section is renamed and nothing moves', async () => {
        const { nav } = await loadUnder('/admin/dashboard');
        const caAdmin = nav.visibleNavSections(nav.adminNavSections, (i) => i.path === '/ceremonies' || i.path === '/audit');
        expect(caAdmin.map((s) => [s.title, s.items.map((i) => i.path)])).toEqual([['Approvals', ['/ceremonies']], ['Administration', ['/audit']]]);
        const everything = nav.visibleNavSections(nav.adminNavSections, () => true);
        expect(everything.map((s) => s.title)).toEqual(nav.adminNavSections.map((s) => s.title));
        expect(everything.flatMap((s) => s.items)).toEqual(nav.adminNavSections.flatMap((s) => s.items));
        expect(nav.adminNavSections.filter((s) => s.items.some((i) => i.path === '/ceremonies')).map((s) => s.title)).toEqual(['Approvals']);
    });

    it('is left out when the viewer has nothing in it', async () => {
        const { nav } = await loadUnder('/admin/dashboard');
        const sections = nav.visibleNavSections(nav.adminNavSections, (i) => i.path === '/dashboard');
        expect(sections.map((s) => s.title)).toEqual(['Overview']);
    });

    it('is titled by the same rule in the sidebar and the search', () => {
        expect(read('modularca.adminui/src/components/Layout.tsx')).toContain('visibleNavSections(navSections,');
        expect(read('modularca.adminui/src/components/GlobalSearch.tsx')).toContain('visibleNavSections(navSections,');
    });
});

describe('the scope control', () => {
    const labA = ca('lab-a', 'Lab A Root CA', 's1', [Capabilities.CaManage]);
    const labB = ca('lab-b', 'Lab B Issuing CA', 's1', [Capabilities.CaManage]);

    it('has nothing to choose for someone who can see exactly one CA', () => {
        const caps = oneCaOperator;
        expect(soleScopeCa(consoleCas(caps), spacesOf(caps), canScopeToAll(caps))?.name).toBe('Lab Root CA');
    });

    it('offers a choice with two CAs, all CAs, or a space beyond the one CA', () => {
        expect(soleScopeCa([labA, labB], [{ id: 's1', name: 'Test Lab', slug: 'lab' }], false)).toBeNull();
        expect(soleScopeCa([labA], [{ id: 's1', name: 'Test Lab', slug: 'lab' }], true)).toBeNull();
        expect(soleScopeCa([labA], [{ id: 's1', name: 'Test Lab', slug: 'lab' }, { id: 's2', name: 'Other', slug: 'other' }], false)).toBeNull();
        expect(soleScopeCa([], [], false)).toBeNull();
    });

    it('leaves the scope itself as it was', () => {
        expect(defaultScope(oneCaOperator)).toEqual({ kind: 'space', spaceId: 's1', slug: 'lab', name: 'Test Lab' });
    });

    it('names a CA by its display name; the URL still carries its label', () => {
        const scope = caScope(labA);
        expect(scopeLabel(scope)).toBe('Lab A Root CA');
        expect(parseScope('?ca=lab-a', { system: [], cas: [labA] })).toEqual(scope);
        expect(caDisplayName({ label: 'no-name', name: '' })).toBe('no-name');
        const switcher = read('modularca.adminui/src/components/ScopeSwitcher.tsx');
        expect(switcher).not.toMatch(/ca\.label \|\|/);
        expect(switcher.match(/scopeCaOptionLabel\((t\.name|'Instance'), ca\)/g)).toHaveLength(2);
        expect(read('modularca.adminui/src/components/GlobalSearch.tsx')).toContain('title: caDisplayName(ca)');
    });
});

describe('the switch back to the console', () => {
    it('reads Management Console on the self-service side and keeps its tooltip', () => {
        const bar = read('modularca.adminui/src/components/TopBar.tsx');
        expect(bar).toContain("{PORTAL === 'admin' ? 'Self-service' : 'Management Console'}");
        expect(bar).toContain("'Open the management console'");
        expect(bar).not.toContain("'Administration'");
    });
});

describe('the search placeholder', () => {
    it('promises an operator pages and certificates only', () => {
        const has = recordSearches((g) => gateAllows(oneCaOperator, g, defaultScope(oneCaOperator)));
        expect(searchPlaceholder(has)).toBe('Search pages, certificates…  (Ctrl+K)');
    });

    it('promises an administrator certificates, CAs and users', () => {
        const has = recordSearches((g) => gateAllows(administrator, g, ALL_SCOPE));
        expect(searchPlaceholder(has)).toBe('Search pages, certificates, CAs, users…  (Ctrl+K)');
    });

    it('promises pages alone where no record search runs', () => {
        expect(searchPlaceholder({ certificates: false, cas: false, users: false })).toBe('Search pages…  (Ctrl+K)');
        expect(read('modularca.adminui/src/components/GlobalSearch.tsx')).toContain('placeholder={searchPlaceholder(');
    });
});

describe('the Events bar', () => {
    it('is shown to whoever may read the audit log, and not to an operator', async () => {
        const { nav } = await loadUnder('/admin/dashboard');
        expect(nav.showsEventsBar('admin', (g) => gateAllows(oneCaOperator, g, defaultScope(oneCaOperator)))).toBe(false);
        expect(nav.showsEventsBar('admin', (g) => gateAllows(administrator, g, ALL_SCOPE))).toBe(true);
        expect(nav.showsEventsBar('user', () => true)).toBe(false);
        expect(read('modularca.adminui/src/components/Layout.tsx')).toContain('{showsEventsBar(PORTAL, allows) && <LogPanel />}');
    });
});

describe('the time zone in the footer', () => {
    const winter = new Date('2026-01-15T12:00:00Z');
    const summer = new Date('2026-07-15T12:00:00Z');

    it('formats offsets as UTC+HH:MM, UTC-HH:MM and plain UTC', () => {
        expect(utcOffsetText(-420)).toBe('UTC-07:00');
        expect(utcOffsetText(330)).toBe('UTC+05:30');
        expect(utcOffsetText(-570)).toBe('UTC-09:30');
        expect(utcOffsetText(0)).toBe('UTC');
    });

    it('names a negative-offset zone and follows its daylight saving', () => {
        expect(timeZoneNote(winter, 'America/Denver')).toBe('Times are shown in MST (UTC-07:00)');
        expect(timeZoneNote(summer, 'America/Denver')).toBe('Times are shown in MDT (UTC-06:00)');
    });

    it('shows the offset alone for a half-hour zone with no short name', () => {
        expect(timeZoneNote(winter, 'Asia/Kolkata')).toBe('Times are shown in UTC+05:30');
    });

    it('says UTC once in UTC', () => {
        expect(timeZoneNote(winter, 'UTC')).toBe('Times are shown in UTC');
    });

    it('is in the footer beside the source notice, in the browser\'s own zone', () => {
        const footer = read('modularca.adminui/src/components/Layout.tsx');
        const at = footer.indexOf('const sourceFooter');
        const block = footer.slice(at, footer.indexOf('</footer>', at));
        expect(block).toContain('<ConsoleSourceNotice server={serverVersion} />');
        expect(block).toContain('{timeZoneNote()}');
    });
});
