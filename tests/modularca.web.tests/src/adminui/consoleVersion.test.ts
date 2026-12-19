import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { consoleFooter, readServerVersion, serverChangedSince } from '@adminui/consoleVersion';

/**
 * The management console's built files are served to anyone, signed in or not, so they carry no
 * version or commit (the owner's decision, 2026-12-18): the console reads both from
 * /api/v1/version after sign-in. Its footer names no version until then, never a placeholder.
 */
const REPO = resolve(__dirname, '../../../..');
const read = (...parts: string[]) => readFileSync(resolve(REPO, ...parts), 'utf8').replace(/\r\n/g, '\n');

function sources(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) return sources(path);
        return /\.(ts|tsx)$/.test(name) ? [path] : [];
    });
}

describe('the console build', () => {
    it('defines no version, commit or build-time constant, and its source reads none', () => {
        expect(read('modularca.adminui/vite.config.ts')).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|__APP_BUILD_TIME__|rev-parse|define:/);
        for (const file of sources(resolve(REPO, 'modularca.adminui/src')))
            expect(readFileSync(file, 'utf8'), file).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|__APP_BUILD_TIME__/);
    });

    it('reads the version from the endpoint that needs sign-in, once per signed-in account', () => {
        const version = read('modularca.adminui/src/version.ts');
        expect(version).toContain("apiGet<unknown>('/api/v1/version'");
        expect(version).toContain('const userId = user?.id ?? null;');
        expect(version).toContain('if (!userId) { setVersion(null); return; }');
        const layout = read('modularca.adminui/src/components/Layout.tsx');
        expect(layout).toContain('<ConsoleSourceNotice server={serverVersion} />');
        expect(layout).not.toContain('<SourceNotice');
    });
});

describe('the footer before and after the version is read', () => {
    const info = { sourceCodeUrl: 'https://github.com/example/modularca', license: 'AGPL-3.0-only' };

    it('names no version and pins no commit before the read answers', () => {
        const footer = consoleFooter(null, info);
        expect(footer.version).toBeNull();
        expect(footer.commit).toBeNull();
        expect(footer.sourceHref).toBe('https://github.com/example/modularca');
        expect(footer.noticesHref).toBe('https://github.com/example/modularca/blob/HEAD/THIRD-PARTY-NOTICES.md');
        expect(footer.license).toBe('AGPL-3.0-only');
        expect(Object.values(footer).filter((v) => v !== null).join(" ")).not.toMatch(/undefined|unknown|\bv\d/);
    });

    it('names the version and pins the links to the commit once it has', () => {
        const footer = consoleFooter({ version: '0.4.7-dev.1.13', commit: 'abc1234', buildTime: null }, info);
        expect(footer.version).toBe('v0.4.7-dev.1.13');
        expect(footer.commit).toBe('abc1234');
        expect(footer.sourceHref).toBe('https://github.com/example/modularca/tree/abc1234');
        expect(footer.noticesHref).toBe('https://github.com/example/modularca/blob/abc1234/THIRD-PARTY-NOTICES.md');
    });

    it('pins nothing to a commit the server does not know, and falls back to upstream before the info answers', () => {
        const footer = consoleFooter({ version: '0.4.7', commit: 'unknown', buildTime: null }, null);
        expect(footer.version).toBe('v0.4.7');
        expect(footer.commit).toBeNull();
        expect(footer.license).toBe('AGPL-3.0-only');
        expect(footer.sourceHref).not.toContain('unknown');
    });

    it('takes no version from an answer without one', () => {
        expect(readServerVersion(null)).toBeNull();
        expect(readServerVersion({ commit: 'abc1234' })).toBeNull();
        expect(readServerVersion({ version: ' ' })).toBeNull();
        expect(readServerVersion({ version: '0.4.7' })).toEqual({ version: '0.4.7', commit: 'unknown', buildTime: null });
    });
});

describe('a server updated under an open page', () => {
    const a = { version: '0.4.7-dev.1.12', commit: 'aaaaaaa', buildTime: null };
    const b = { version: '0.4.7-dev.1.13', commit: 'bbbbbbb', buildTime: null };

    it('is told from the first version the page read, and only once both are known', () => {
        expect(serverChangedSince(a, b)).toBe(true);
        expect(serverChangedSince(a, { ...a })).toBe(false);
        expect(serverChangedSince(a, { ...a, commit: 'ccccccc' })).toBe(true);
        expect(serverChangedSince(null, b)).toBe(false);
        expect(serverChangedSince(a, null)).toBe(false);
    });
});
