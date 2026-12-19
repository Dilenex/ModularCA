import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { docsFooter, readRunningVersion, sourceRef } from '@docsui/runningVersion';

/**
 * The documentation's files are served to anyone, so they carry no version or commit (the owner's
 * decision, 2026-12-18): the shell reads both from /api/v1/version once the session is verified,
 * and the pages show them only then.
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

describe('the documentation build', () => {
    it('defines no version, commit or build-time constant, and its source reads none', () => {
        expect(read('modularca.docsui/vite.config.ts')).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|__APP_BUILD_TIME__|rev-parse|versionDefine/);
        for (const file of sources(resolve(REPO, 'modularca.docsui/src')))
            expect(readFileSync(file, 'utf8'), file).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|__APP_BUILD_TIME__/);
    });

    it('reads the version through the session once it is verified, and the footer and pages take it from there', () => {
        const app = read('modularca.docsui/src/App.tsx');
        expect(app).toContain("authClient.apiGet<unknown>('/api/v1/version', { toast: false })");
        expect(app).toContain("if (authState !== 'ok' || DEV_AUDIENCES) return;");
        expect(app).toContain('footer={<DocsSourceNotice />}');
        expect(read('modularca.docsui/src/pages/Overview.tsx')).toContain('{running && (');
    });
});

describe('the running version in the docs', () => {
    it('is none before it is read, and the links stay on the default branch', () => {
        const footer = docsFooter(null, { sourceCodeUrl: 'https://github.com/example/modularca', license: 'AGPL-3.0-only' });
        expect(footer.version).toBeNull();
        expect(footer.sourceHref).toBe('https://github.com/example/modularca');
        expect(sourceRef(null)).toBe('HEAD');
    });

    it('names the version and pins the commit once read, and pins nothing to an unknown commit', () => {
        const running = readRunningVersion({ version: '0.4.7', commit: 'abc1234' });
        expect(running).toEqual({ version: '0.4.7', commit: 'abc1234' });
        expect(docsFooter(running, null).version).toBe('v0.4.7');
        expect(docsFooter(running, null).noticesHref).toContain('/blob/abc1234/');
        expect(sourceRef(running)).toBe('abc1234');
        expect(readRunningVersion({ version: '0.4.7', commit: 'unknown' })).toEqual({ version: '0.4.7', commit: null });
        expect(readRunningVersion({ commit: 'abc1234' })).toBeNull();
    });
});
