import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { NARROW_SCREEN_BELOW_PX, NARROW_SCREEN_QUERY } from '@shared/narrowScreen';

/**
 * Keeps the SPAs usable on a phone, as far as source can say.
 *
 * There is no browser in this test project, so nothing here measures a rendered page. What it
 * reads from source is what was decided: where the narrow layout begins, which columns make a
 * table's card on the pages a phone is used for, that every top-bar control has a place on a
 * narrow screen, that the sign-in fields ask a phone for the right keyboard and the right
 * autofill, that no element is given a fixed width wider than a phone, and that every dialog
 * panel scrolls within the screen.
 *
 * What it cannot catch: content that is too wide without a fixed width (a long unbroken word, a
 * row of buttons that does not wrap, a grid of flexible tracks), two touch areas that overlap, a
 * control hidden behind the on-screen keyboard, anything positioned by script, and whether any of
 * it looks right. Those need a phone, or a browser's device toolbar.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const count = (text: string, needle: string): number => text.split(needle).length - 1;

const UI_TREES = [
    'modularca.adminui/src', 'modularca.publicui/src', 'modularca.docsui/src', 'modularca.setupui/src',
    'shared/common/src', 'shared/authenticated/src',
];

/** Every .tsx file under the UI trees, as a path from the repository root with forward slashes. */
function componentFiles(): string[] {
    const out: string[] = [];
    const walk = (dir: string) => {
        for (const entry of readdirSync(dir)) {
            const full = join(dir, entry);
            if (statSync(full).isDirectory()) { if (entry !== 'node_modules' && entry !== 'dist') walk(full); }
            else if (entry.endsWith('.tsx')) out.push(relative(ROOT, full).replace(/\\/g, '/'));
        }
    };
    for (const tree of UI_TREES) walk(join(ROOT, tree));
    return out;
}

/** The opening tags of an element in JSX source, each whole: `>` inside an attribute's braces does not end one. */
function openingTags(source: string, name: string): string[] {
    const out: string[] = [];
    const start = new RegExp(`<${name}(?=[\\s/>])`, 'g');
    for (let m = start.exec(source); m; m = start.exec(source)) {
        let depth = 0;
        let quote: string | null = null;
        let i = m.index;
        for (; i < source.length; i++) {
            const ch = source[i];
            if (quote) { if (ch === quote) quote = null; continue; }
            if (depth === 0 && (ch === '"' || ch === '\'')) { quote = ch; continue; }
            if (ch === '{') depth++;
            else if (ch === '}') depth--;
            else if (ch === '>' && depth === 0) break;
        }
        out.push(source.slice(m.index, i + 1));
    }
    return out;
}

/** The bodies of every block opened by `opener` (an at-rule with its condition) in a stylesheet. */
function blocks(css: string, opener: string): string[] {
    const out: string[] = [];
    for (let at = css.indexOf(opener); at !== -1; at = css.indexOf(opener, at + 1)) {
        const open = css.indexOf('{', at);
        let depth = 0;
        let i = open;
        for (; i < css.length; i++) {
            if (css[i] === '{') depth++;
            else if (css[i] === '}' && --depth === 0) break;
        }
        out.push(css.slice(open + 1, i));
    }
    return out;
}

const NARROW_MEDIA = '@media (width < 48rem)';

describe('where the narrow layout begins', () => {
    const ledger = read('shared/common/src/theme/ledger.css');

    it('is one width, the same in script and in the stylesheets', () => {
        expect(NARROW_SCREEN_BELOW_PX).toBe(48 * 16);
        expect(NARROW_SCREEN_QUERY).toBe('(max-width: 767.98px)');
        for (const sheet of [ledger, read('modularca.docsui/src/index.css')]) {
            const conditions = sheet.match(/@media \((?:min-|max-)?width[^)]*\)/g) ?? [];
            expect(conditions.length).toBeGreaterThan(0);
            expect(new Set(conditions)).toEqual(new Set([NARROW_MEDIA]));
        }
    });

    it('sizes controls for a finger only below it, so a wide screen stays as dense as it was', () => {
        const narrow = blocks(ledger, NARROW_MEDIA).join('\n');
        // 44px, as rem. Every use of it is inside a narrow block.
        expect(count(ledger, '2.75rem')).toBeGreaterThan(0);
        expect(count(narrow, '2.75rem')).toBe(count(ledger, '2.75rem'));
        expect(narrow).toContain('button::after, [role="button"]::after, summary::after');
        expect(narrow).toMatch(/select,\s*textarea \{\s*min-height: 2\.75rem;/);
        // 16px text in a field: below that, iOS zooms the page on focus.
        expect(narrow).toMatch(/select,\s*textarea \{\s*font-size: 1rem;/);
        expect(narrow).toMatch(/input\[type="checkbox"\], input\[type="radio"\] \{\s*width: 1\.25rem;/);
    });

    it('gives a tab row its own scroll and a dialog panel a height it cannot exceed', () => {
        expect(blocks(ledger, '@utility tab-strip')[0]).toContain('overflow-x: auto');
        const panel = blocks(ledger, '@utility dialog-panel')[0];
        expect(panel).toContain('max-height: calc(100dvh - 2rem)');
        expect(panel).toContain('overflow-y: auto');
        for (const page of ['modularca.adminui/src/pages/Settings.tsx', 'modularca.adminui/src/pages/AuditLogs.tsx']) {
            expect(read(page), page).toContain('className="tab-strip"');
        }
    });
});

describe('a table on a narrow screen', () => {
    const table = read('shared/common/src/components/DataTable.tsx');

    it('is cards or the grid, never both, and the grid is untouched by the cards', () => {
        expect(count(table, '{narrow && !busy && !error && rows.length > 0 && (')).toBe(2); // the cards, and their select-all
        expect(count(table, '{!narrow && !busy && !error && rows.length > 0 && (')).toBe(1);
        const cards = table.indexOf('<ul data-table-cards');
        const grid = table.indexOf('{!narrow && !busy && !error && rows.length > 0 && (');
        expect(cards).toBeGreaterThan(0);
        expect(grid).toBeGreaterThan(cards);
        // The grid's fixed tracks and its floor width exist only in the grid.
        expect(table.slice(cards, grid)).not.toContain('gridTemplate');
        expect(table.slice(cards, grid)).not.toContain('tableMinWidth');
    });

    it('has a phone answer for what the header row did: sorting and select-all', () => {
        expect(table).toContain('aria-label="Sort by"');
        expect(table).toMatch(/\{narrow && !busy && !error && rows\.length > 0 && \(\s*<label[^>]*>\s*<input ref=\{selectAllRef\}/);
    });

    it('leaves out the selection line of a table that holds nothing to tick, as it leaves out its layout and export', () => {
        expect(table).toContain('const holdsNothing = !loading && !error && loadedRows.length === 0 && totalCount == null && !onExport;');
        // Paged by a server or not: an empty page has nothing to tick, so no "None selected" line.
        expect(table).toContain('const tickable = useMemo(() => (rowSelectable ? loadedRows.filter(rowSelectable) : loadedRows), [loadedRows, rowSelectable]);');
        expect(table).toContain('const selecting = !!selectable && !error && (tickable.length > 0 || selected.size > 0 || !!allMatchingSelected);');
        expect(table).not.toContain('{(selecting || toolbarAction) && (');
        // "+ New" ends the first line when there is no selection line.
        expect(table).toContain('{!selecting && toolbarAction}');
        // An action no tickable row could take is left out.
        expect(table).toContain('(bulkActions ?? []).filter((a) => !a.enabledFor || selected.size > 0 || tickable.some(a.enabledFor))');
    });

    it('opens from a card what the row opens, by a real button too', () => {
        const cards = table.slice(table.indexOf('<ul data-table-cards'), table.indexOf('{/* grid */}'));
        for (const step of ['if (onRowOpen) onRowOpen(r);', 'else if (renderDrawer) setDrawerRow(r);', 'else if (expandable) setExpandedKey(', 'else if (detailPath) { const to = detailPath(r); if (to) navigate(to); }']) {
            expect(cards).toContain(step);
        }
        expect(cards).toContain('<button type="button" onClick={open}');
        expect(cards).toContain('aria-expanded={fieldsOpen}');
    });

    /**
     * The pages a phone is used for. Each number is how many column sets the file defines for
     * its list (the audit page builds one per kind of log); every set marks one title and one
     * status, and at least one fact.
     */
    const PHONE_TABLES: Record<string, number> = {
        'pages/Certificates.tsx': 1,
        'pages/CertificateRequests.tsx': 1,
        'pages/Ceremonies.tsx': 1,
        'pages/CaManagement.tsx': 1,
        'pages/AuditLogs.tsx': 3,
        'pages/Users.tsx': 1,
        'pages/self/MyCertificates.tsx': 1,
        'pages/self/CertificateRequests.tsx': 1,
        'pages/self/CaInformation.tsx': 1,
    };

    it.each(Object.entries(PHONE_TABLES))('%s names the columns of its card', (file, sets) => {
        const source = read(`modularca.adminui/src/${file}`);
        expect(source).toMatch(/<DataTable[<\s]/);
        expect(count(source, "card: 'title'")).toBe(sets);
        expect(count(source, "card: 'status'")).toBe(sets);
        expect(count(source, "card: 'fact'")).toBeGreaterThanOrEqual(sets);
    });

    it('the audit table inside a record uses the audit page\'s columns, so its card is the same', () => {
        expect(read('modularca.adminui/src/components/AuditTable.tsx')).toContain('columns={buildColumns(tab)}');
    });
});

describe('the top bar on a narrow screen', () => {
    const bar = read('modularca.adminui/src/components/TopBar.tsx');
    const layout = read('modularca.adminui/src/components/Layout.tsx');

    it('renders each control once, whatever the width', () => {
        for (const control of ['<GlobalSearch />', '<ScopeSwitcher />', '<BadgeSwitcher />']) expect(count(bar, control), control).toBe(1);
        expect(read('modularca.adminui/src/components/ScopeSwitcher.tsx')).toContain('id="scope-switcher"');
    });

    it('gives the search, the scope and badge, and the portal switch a narrow-screen home', () => {
        for (const home of ['search', 'scope-and-badge', 'portal-switch']) expect(bar).toContain(`data-topbar-narrow="${home}"`);
        const searchButton = openingTags(bar, 'button').find((tag) => tag.includes('data-topbar-narrow="search"'));
        expect(searchButton).toBeDefined();
        expect(searchButton).toContain('lg:hidden');
        expect(searchButton).toContain('aria-expanded={searchOpen}');
        expect(searchButton).toContain('aria-controls="topbar-search"');
        expect(bar).toContain('id="topbar-search"');
        expect(bar).toContain("${searchOpen ? 'flex' : 'hidden'} lg:flex");
    });

    it('hides nothing below lg except a badge row with nothing to choose', () => {
        expect(count(bar, 'hidden lg:')).toBe(1);
        expect(bar).toContain("${narrowControlsRow ? 'flex' : 'hidden lg:flex'}");
    });

    it('says whether the menu is open, and the menu closes on Escape', () => {
        const menuButton = openingTags(bar, 'button').find((tag) => tag.includes('aria-label="Open navigation"'));
        expect(menuButton).toContain('aria-expanded={sidebarOpen}');
        expect(menuButton).toContain('aria-controls="mobile-navigation"');
        expect(layout).toContain('id="mobile-navigation"');
        expect(layout).toContain("if (e.key === 'Escape') setSidebarOpen(false);");
    });

    it('lets the source notice scroll with the page on a phone, and renders it once', () => {
        expect(count(layout, '<ConsoleSourceNotice')).toBe(1);
        expect(layout).toContain('{narrow && sourceFooter}');
        expect(layout).toContain('{!narrow && sourceFooter}');
    });
});

describe('fields a phone fills in', () => {
    const inputs = (file: string) => openingTags(read(file), 'input');
    const PASSWORD_AUTOFILL = /autoComplete="(current-password|new-password|off)"/;

    it('the sign-in form names the username and the password for autofill, and does not capitalize the username', () => {
        const fields = inputs('modularca.adminui/src/pages/Login.tsx');
        const username = fields.find((tag) => tag.includes('id="login-username"'));
        expect(username).toContain('autoComplete="username"');
        expect(username).toContain('autoCapitalize="none"');
        expect(username).toContain('autoCorrect="off"');
        expect(fields.find((tag) => tag.includes('id="login-password"'))).toContain('autoComplete="current-password"');
    });

    it.each([
        'modularca.adminui/src/pages/Login.tsx',
        'modularca.adminui/src/pages/Claim.tsx',
        'modularca.setupui/src/pages/AdminAccount.tsx',
    ])('every password field of %s says what it is to a password manager', (file) => {
        const passwords = inputs(file).filter((tag) => /type="password"|\? 'text' : 'password'/.test(tag));
        expect(passwords.length).toBeGreaterThan(0);
        for (const tag of passwords) expect(tag).toMatch(PASSWORD_AUTOFILL);
    });

    it('the change-password form of My Security does too', () => {
        const passwords = inputs('shared/authenticated/src/pages/MySecurity.tsx').filter((tag) => tag.includes('type="password"') && !tag.includes('maxLength={6}'));
        expect(passwords).toHaveLength(3);
        for (const tag of passwords) expect(tag).toMatch(PASSWORD_AUTOFILL);
    });

    it.each([
        ['modularca.adminui/src/pages/MfaVerify.tsx', 1],
        ['modularca.adminui/src/pages/MfaSetup.tsx', 1],
        ['shared/authenticated/src/components/StepUpMfaModal.tsx', 1],
        ['shared/authenticated/src/pages/MySecurity.tsx', 2],
    ] as const)('a one-time code in %s gets the number pad and the code from a text message', (file, howMany) => {
        const codes = inputs(file).filter((tag) => tag.includes('maxLength={6}'));
        expect(codes).toHaveLength(howMany);
        for (const tag of codes) {
            expect(tag).toContain('inputMode="numeric"');
            expect(tag).toContain('autoComplete="one-time-code"');
        }
    });

    it('the setup token is typed as it is printed: no capitals, no correction, no autofill', () => {
        const token = inputs('modularca.setupui/src/pages/Welcome.tsx').find((tag) => tag.includes('value={setupToken}'));
        for (const attribute of ['autoCapitalize="none"', 'autoCorrect="off"', 'spellCheck={false}', 'autoComplete="off"']) {
            expect(token).toContain(attribute);
        }
    });

    it('the explanation behind an (i) opens on a tap, not only under a pointer', () => {
        const forms = read('shared/common/src/components/forms.tsx');
        const tip = forms.slice(forms.indexOf('export const InfoTip'), forms.indexOf('const infoLabelClass'));
        expect(tip).toContain('onClick={(e) => { e.preventDefault(); setOpen((o) => !o); }}');
        expect(tip).toContain('aria-expanded={open}');
    });
});

describe('nothing is wider than a phone unless it scrolls within itself', () => {
    /** The narrowest phone is 360px wide; less the page's own padding, an element has about this much. */
    const PHONE_CONTENT_PX = 320;
    /** A variant that applies only at or above a breakpoint: such a width never reaches a phone. */
    const WIDE_ONLY = /^(?:[a-z0-9-]+:)*(?:sm|md|lg|xl|2xl):/;

    /**
     * Fixed widths wider than a phone that are meant: each is inside an element that scrolls
     * sideways, so it widens that element's content and not the page.
     */
    const SCROLLS_WITHIN: Record<string, Record<string, string>> = {
        'modularca.adminui/src/components/LogPanel.tsx': { 'min-w-[640px]': 'the Events table, inside the panel\'s overflow-auto body' },
        'modularca.adminui/src/components/RequestProfileRulesEditor.tsx': {
            'min-w-[600px]': 'the rules table, inside an overflow-x-auto box',
            'min-w-[420px]': 'the test-result table, inside an overflow-x-auto box',
        },
        'modularca.adminui/src/pages/SpacesAndQuotas.tsx': { 'max-md:min-w-[840px]': 'a quota row and the quota heading row, inside an overflow-x-auto list' },
    };

    const files = componentFiles();
    const toPx = (value: string, unit: string) => Number(value) * (unit === 'rem' ? 16 : 1);

    it('finds the components to check', () => {
        expect(files.length).toBeGreaterThan(150);
    });

    it('no element has a fixed width, or a minimum width, wider than a phone', () => {
        const offenders: string[] = [];
        const used = new Set<string>();
        const width = /(?<![\w\]:-])((?:[a-z0-9-]+:)*)((?:min-w|w)-(?:\[(\d+(?:\.\d+)?)(px|rem)\]|(\d{2,3})(?![\w/.[])))/g;
        for (const file of files) {
            const lines = read(file).split('\n');
            lines.forEach((line, at) => {
                for (const m of line.matchAll(width)) {
                    const [, variants, utility, value, unit, steps] = m;
                    const px = steps ? Number(steps) * 4 : toPx(value, unit);
                    if (px <= PHONE_CONTENT_PX || WIDE_ONLY.test(variants)) continue;
                    const token = `${variants}${utility}`;
                    if (line.includes('max-w-[calc(100vw')) continue; // capped to the screen in the same class list
                    if (SCROLLS_WITHIN[file]?.[token]) { used.add(`${file} ${token}`); continue; }
                    offenders.push(`${file}:${at + 1} ${token}`);
                }
            });
        }
        expect(offenders).toEqual([]);
        // An allowance nobody uses any more is removed, so the list cannot hide a new offender.
        const allowed = Object.entries(SCROLLS_WITHIN).flatMap(([file, tokens]) => Object.keys(tokens).map((token) => `${file} ${token}`));
        expect([...used].sort()).toEqual(allowed.sort());
    });

    it('no grid has fixed tracks that add up to more than a phone, unless it sets the width it scrolls at', () => {
        const offenders: string[] = [];
        for (const file of files) {
            read(file).split('\n').forEach((line, at) => {
                for (const m of line.matchAll(/(?<![\w:-])((?:[a-z0-9-]+:)*)grid-cols-\[([^\]]+)\]/g)) {
                    if (WIDE_ONLY.test(m[1])) continue;
                    let px = 0;
                    for (const track of m[2].matchAll(/(?<![\w(.])(\d+(?:\.\d+)?)(px|rem)/g)) px += toPx(track[1], track[2]);
                    if (px > PHONE_CONTENT_PX && !line.includes('min-w-[')) offenders.push(`${file}:${at + 1} ${m[0]} (${px}px of fixed tracks)`);
                }
            });
        }
        expect(offenders).toEqual([]);
    });

    it('every dialog panel is the kind that scrolls within the screen', () => {
        const offenders: string[] = [];
        let dialogs = 0;
        for (const file of files) {
            const lines = read(file).split('\n');
            lines.forEach((line, at) => {
                if (!(line.includes('fixed inset-0') && line.includes('items-center') && line.includes('justify-center'))) return;
                dialogs++;
                if (!lines.slice(at, at + 8).some((l) => l.includes('dialog-panel'))) offenders.push(`${file}:${at + 1}`);
            });
        }
        expect(dialogs).toBeGreaterThan(15);
        expect(offenders).toEqual([]);
    });

    it('the API reference stacks its field tables, and the documentation scrolls a code block or a table within itself', () => {
        // The card's parameters, and the fields of a request or response shape.
        const card = read('modularca.docsui/src/components/EndpointCard.tsx') + read('modularca.docsui/src/components/SchemaView.tsx');
        expect(count(card, '<table')).toBe(2);
        expect(count(card, '<table className="stack-table ')).toBe(2);
        const narrow = blocks(read('modularca.docsui/src/index.css'), NARROW_MEDIA).join('\n');
        expect(narrow).toMatch(/main pre \{[^}]*overflow-x: auto;/);
        expect(narrow).toMatch(/main table:not\(\.stack-table\) \{[^}]*overflow-x: auto;/);
        expect(narrow).toMatch(/\.stack-table thead \{[^}]*clip-path: inset\(50%\);/);
    });
});

describe('faint text in the light theme', () => {
    const luminance = (hex: string): number => {
        const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
            .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const contrast = (a: string, b: string): number => {
        const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
        return (hi + 0.05) / (lo + 0.05);
    };

    it('reads at 4.5 to 1 on a card and on the page ground', () => {
        const light = read('shared/common/src/theme/ledger.css').split('--ink-faint:')[1].trim().slice(0, 7);
        expect(light).toMatch(/^#[0-9A-F]{6}$/i);
        expect(contrast(light, '#FFFFFF')).toBeGreaterThanOrEqual(4.5);
        expect(contrast(light, '#F5F7F8')).toBeGreaterThanOrEqual(4.5);
    });
});

describe('cards in plain flow', () => {
    it('pair only count tiles, never a notice or a strip above the others', async () => {
        const { pairsInFlow } = await import('@shared/cardLayout');
        expect(pairsInFlow({ ask: 200 })).toBe(true);
        expect(pairsInFlow({ ask: 201 })).toBe(false);
        expect(pairsInFlow({ ask: 0 })).toBe(false);
        expect(pairsInFlow({ ask: 120, static: 'top' })).toBe(false);
    });
});
