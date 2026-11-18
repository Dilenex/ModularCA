import { basename, resolve } from 'node:path';
import type { Plugin } from 'vite';
import { CONTENT_AUDIENCES } from '../src/docs/catalog.ts';
// @ts-expect-error A plain .mjs with no types, shared with the command line.
import { checkContentSplit } from './check-content-split.mjs';

/**
 * Splits the docs build into a shell and gated content, and proves it.
 *
 * Every module in `src/content/` is a content unit: the reader loads it with a dynamic import, so
 * the bundler gives it a file of its own. This plugin
 *  - names that file `content/<unit id>-<hash>.js` and every other chunk `assets/...`;
 *  - refuses a build in which documentation sources (pages, API reference data, the catalog,
 *    the reader) end up in any chunk that is not a content unit's own, or in which one unit's
 *    file carries another unit's sources;
 *  - writes `content/manifest.json`, mapping each file to its unit and the audiences the catalog
 *    (`src/docs/catalog.ts`) gives it. The server serves a file under `/docs/content/` only to a
 *    documentation ticket with one of those audiences, and never a file the manifest leaves out;
 *  - after the files are written, runs `check-content-split.mjs` over them and fails the build
 *    when the shell holds documentation text.
 */
export function docsContentSplit(): Plugin {
    const root = process.cwd();
    const slash = (p: string) => p.replace(/\\/g, '/');
    const contentDir = slash(resolve(root, 'src', 'content')) + '/';
    /** Sources that hold documentation, or name it: never allowed in the shell. */
    const guarded = ['pages', 'data', 'content', 'docs'].map((d) => slash(resolve(root, 'src', d)) + '/');
    /** What the reader's own file may hold of those: itself and the catalog. */
    const readerMay = [contentDir + 'reader.tsx', slash(resolve(root, 'src', 'docs')) + '/'];

    const clean = (id: string) => slash(id).replace(/[?#].*$/, '');
    const isGuarded = (id: string) => guarded.some((g) => clean(id).startsWith(g));
    const unitOf = (id: string | null | undefined): string | null => {
        if (!id) return null;
        const path = clean(id);
        if (!path.startsWith(contentDir)) return null;
        const name = path.slice(contentDir.length);
        return /^[a-z0-9-]+\.tsx?$/.test(name) ? name.replace(/\.tsx?$/, '') : null;
    };

    let outDir = resolve(root, 'dist');
    let wrote = false;

    return {
        name: 'modularca-docs-content-split',
        apply: 'build',

        config() {
            return {
                build: {
                    rolldownOptions: {
                        output: {
                            chunkFileNames: (chunk: { facadeModuleId?: string | null }) =>
                                unitOf(chunk.facadeModuleId) ? 'content/[name]-[hash].js' : 'assets/[name]-[hash].js',
                        },
                    },
                },
            };
        },

        configResolved(config) {
            outDir = resolve(config.root, config.build.outDir);
        },

        generateBundle(options, bundle) {
            const files: Record<string, { id: string; audiences: readonly string[] }> = {};
            const audiencesOf = CONTENT_AUDIENCES as Record<string, readonly string[]>;
            const seen = new Set<string>();

            for (const chunk of Object.values(bundle)) {
                if (chunk.type !== 'chunk') continue;
                const unit = unitOf(chunk.facadeModuleId);
                const guardedModules = chunk.moduleIds.filter(isGuarded).map(clean);

                if (!unit) {
                    if (chunk.fileName.startsWith('content/')) {
                        this.error(`${chunk.fileName} is under content/ but is not a content unit.`);
                    }
                    if (guardedModules.length > 0) {
                        this.error(
                            `${chunk.fileName} is not a content unit, yet it holds documentation sources:\n  ` +
                            guardedModules.join('\n  ') +
                            '\nA module two content units share is hoisted into a common chunk, which the server ' +
                            'serves to anyone. Give each unit its own sources.');
                    }
                    continue;
                }

                if (!chunk.fileName.startsWith(`content/${unit}-`)) {
                    this.error(`The content unit "${unit}" was written to ${chunk.fileName}, outside content/.`);
                }
                if (!(unit in audiencesOf) || audiencesOf[unit].length === 0) {
                    this.error(`The content unit "${unit}" (src/content) has no audience in src/docs/catalog.ts.`);
                }
                if (seen.has(unit)) this.error(`The content unit "${unit}" was built twice.`);
                seen.add(unit);

                const own = contentDir + unit + '.';
                const foreign = guardedModules.filter((m) =>
                    unit === 'reader'
                        ? !readerMay.some((allowed) => m.startsWith(allowed))
                        : m.startsWith(contentDir) ? !m.startsWith(own) : m.startsWith(slash(resolve(root, 'src', 'docs')) + '/'));
                if (foreign.length > 0) {
                    this.error(`The content unit "${unit}" (${chunk.fileName}) holds sources that are not its own:\n  ` + foreign.join('\n  '));
                }

                const name = basename(chunk.fileName);
                files[name] = { id: unit, audiences: audiencesOf[unit] };
                // A source map holds the sources themselves, so it is gated like its file.
                if (options.sourcemap) files[`${name}.map`] = { id: unit, audiences: audiencesOf[unit] };
            }

            for (const unit of Object.keys(audiencesOf)) {
                if (!seen.has(unit)) this.error(`The catalog's content unit "${unit}" has no module in src/content, or nothing loads it.`);
            }

            const sorted = Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
            this.emitFile({
                type: 'asset',
                fileName: 'content/manifest.json',
                source: JSON.stringify({ version: 1, files: sorted }, null, 2) + '\n',
            });
        },

        writeBundle() {
            wrote = true;
        },

        closeBundle() {
            if (!wrote) return;
            const { problems, counts } = checkContentSplit(outDir, root);
            if (problems.length > 0) {
                throw new Error(`The docs content split does not hold (${problems.length}):\n  - ` + problems.join('\n  - '));
            }
            // eslint-disable-next-line no-console
            console.log(`content split ok: ${counts.units} content units in ${counts.contentFiles} files; ` +
                `${counts.shellFiles} shell files hold none of ${counts.sentinels} sentences from the sources.`);
        },
    };
}
