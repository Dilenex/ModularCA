// Proves, on the built output, that the documentation is split the way the server's gate assumes:
//
//   - everything under dist/content/ is listed in dist/content/manifest.json with at least one
//     known audience, and everything the manifest lists is there;
//   - the manifest covers every content unit of the catalog, and nothing else;
//   - no file outside dist/content/ (the shell: index.html, the entry script, shared chunks,
//     styles, their source maps) holds documentation text.
//
// The last point is checked with sentences taken from the sources themselves: prose lines of the
// pages and summaries of the API reference data (generated JSON and any .ts data), plus the
// navigation labels. They must be found
// under content/ (which proves the check can see them in minified output) and nowhere else.
//
// The docs build runs this after every production build (see contentSplit.ts) and fails with it.
// By hand: node build/check-content-split.mjs [dist directory]
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const PROJECT = resolve(HERE, '..');
const AUDIENCES = ['administrator', 'operator', 'auditor', 'requester'];

/** A sentence from each of several pages and data files, checked by name so a failure is readable. */
const KNOWN_STRINGS = [
    'For an administrator whose instance has just finished setup.',
    'For a person who requests and uses certificates and has no administrative role.',
    // The API reference (generated JSON), by its hand-kept part, which does not change with the API.
    'Readiness report: the overall status with the data of every health check.',
    'Quick Start: self-service',
    'Configuration Lifecycle',
    'Groups & Permissions',
];

/** Shortest source line or summary worth using: shorter ones collide with ordinary UI text. */
const MIN_SENTINEL = 40;

function walk(dir) {
    const out = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) out.push(...walk(path));
        else out.push(path);
    }
    return out;
}

const read = (path) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

/** Prose lines of a page: a whole source line of plain words, as JSX text reaches the bundle. */
function pageSentinels(source) {
    const found = [];
    for (const raw of source.split('\n')) {
        const line = raw.trim();
        if (line.length >= MIN_SENTINEL && /^[A-Za-z][A-Za-z0-9 ,.;:()/-]*[A-Za-z.]$/.test(line) && / [a-z]+ [a-z]+ /.test(line)) {
            found.push(line);
        }
    }
    return found;
}

/** Summaries of the API reference data: single-quoted values with no escapes. */
function dataSentinels(source) {
    const found = [];
    for (const match of source.matchAll(/\b(?:summary|responseDescription|notes|description): '([^'\\\n]*)'/g)) {
        if (match[1].length >= MIN_SENTINEL) found.push(match[1]);
    }
    return found;
}

/** Summaries and descriptions of the generated API reference (JSON), at any depth. */
function jsonSentinels(source) {
    const found = [];
    const visit = (value) => {
        if (Array.isArray(value)) { for (const v of value) visit(v); return; }
        if (!value || typeof value !== 'object') return;
        for (const [key, v] of Object.entries(value)) {
            if ((key === 'summary' || key === 'description') && typeof v === 'string') {
                // A paragraph at most: the bundle keeps the text, but the check compares on one line.
                for (const line of v.split('\n')) if (line.length >= MIN_SENTINEL) found.push(line);
            } else visit(v);
        }
    };
    visit(JSON.parse(source));
    return found;
}

/** The navigation labels of the catalog that are more than one common word. */
function catalogSentinels(source) {
    const found = [];
    for (const match of source.matchAll(/\blabel: '([^'\\\n]*)'/g)) {
        if (match[1].includes(' ') && match[1].length >= 12) found.push(match[1]);
    }
    return found;
}

export function collectSentinels(project = PROJECT) {
    const sentinels = new Map(); // text -> source file
    const add = (file, texts) => { for (const t of texts) if (!sentinels.has(t)) sentinels.set(t, relative(project, file)); };
    for (const file of walk(join(project, 'src', 'pages'))) add(file, pageSentinels(read(file)));
    for (const file of walk(join(project, 'src', 'data'))) add(file, file.endsWith('.json') ? jsonSentinels(read(file)) : dataSentinels(read(file)));
    add(join(project, 'src', 'docs', 'catalog.ts'), catalogSentinels(read(join(project, 'src', 'docs', 'catalog.ts'))));
    return sentinels;
}

/** The ids of the catalog's content units, read from the source so this script needs no TypeScript. */
function catalogIds(project) {
    const source = read(join(project, 'src', 'docs', 'catalog.ts'));
    const block = source.slice(source.indexOf('export const CONTENT_AUDIENCES'), source.indexOf('} as const satisfies'));
    return [...block.matchAll(/^\s*'([a-z0-9-]+)':/gm)].map((m) => m[1]);
}

/**
 * Checks a built docs app. Returns the list of problems (empty when the split holds) and a few
 * counts for the build log.
 */
export function checkContentSplit(dist, project = PROJECT) {
    const problems = [];
    const contentDir = join(dist, 'content');
    const manifestPath = join(contentDir, 'manifest.json');
    if (!existsSync(manifestPath)) {
        return { problems: [`${relative(project, manifestPath)} is missing: the server would refuse every documentation page.`], counts: {} };
    }

    let manifest;
    try {
        manifest = JSON.parse(read(manifestPath));
    } catch (e) {
        return { problems: [`content/manifest.json is not JSON: ${e.message}`], counts: {} };
    }
    if (manifest.version !== 1 || typeof manifest.files !== 'object' || manifest.files === null) {
        return { problems: ['content/manifest.json is not a version 1 manifest.'], counts: {} };
    }

    // 1. The manifest and the content directory list the same files.
    const onDisk = readdirSync(contentDir, { withFileTypes: true });
    for (const entry of onDisk) {
        if (entry.isDirectory()) problems.push(`content/${entry.name}/ is a directory; the gate serves only files directly under content/.`);
        else if (entry.name !== 'manifest.json' && !(entry.name in manifest.files)) problems.push(`content/${entry.name} is not in the manifest, so it would never be served.`);
    }
    const idsSeen = new Set();
    for (const [name, entry] of Object.entries(manifest.files)) {
        if (!/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(name)) problems.push(`The manifest lists "${name}", which is not a plain file name.`);
        if (!existsSync(join(contentDir, name))) problems.push(`The manifest lists content/${name}, which was not built.`);
        const audiences = Array.isArray(entry?.audiences) ? entry.audiences : [];
        if (audiences.length === 0) problems.push(`content/${name} has no audience.`);
        for (const a of audiences) if (!AUDIENCES.includes(a)) problems.push(`content/${name} names the unknown audience "${a}".`);
        if (typeof entry?.id !== 'string') problems.push(`content/${name} has no content id.`);
        else {
            idsSeen.add(entry.id);
            if (!name.startsWith(`${entry.id}-`)) problems.push(`content/${name} does not carry its content id "${entry.id}" in its name.`);
        }
    }

    // 2. The manifest covers the catalog, and only the catalog.
    const ids = catalogIds(project);
    if (ids.length === 0) problems.push('No content units were read from src/docs/catalog.ts.');
    for (const id of ids) if (!idsSeen.has(id)) problems.push(`The catalog's content unit "${id}" is not in the manifest.`);
    for (const id of idsSeen) if (!ids.includes(id)) problems.push(`The manifest names "${id}", which is not a content unit of the catalog.`);

    // 3. No documentation text outside content/.
    const shellFiles = walk(dist).filter((f) => !f.startsWith(contentDir + sep) && /\.(js|mjs|css|html|map|json|txt)$/i.test(f));
    const contentFiles = walk(contentDir).filter((f) => f !== manifestPath);
    const shell = shellFiles.map((f) => ({ name: relative(dist, f), text: readFileSync(f, 'utf8') }));
    const content = contentFiles.map((f) => readFileSync(f, 'utf8')).join('\n');

    const sentinels = collectSentinels(project);
    for (const known of KNOWN_STRINGS) sentinels.set(known, 'the known strings of the check');

    let foundInContent = 0;
    for (const [text, source] of sentinels) {
        // JSX escapes and JSON escapes, and JSON held in a string (JSON.parse("...")): compare on
        // the forms a bundle holds.
        const escaped = JSON.stringify(text).slice(1, -1);
        const needles = [text, escaped, JSON.stringify(escaped).slice(1, -1)];
        if (needles.some((n) => content.includes(n))) foundInContent++;
        for (const file of shell) {
            if (needles.some((n) => file.text.includes(n))) {
                problems.push(`Documentation text is in the shell: ${file.name} holds "${text.slice(0, 80)}" (from ${source}).`);
            }
        }
    }
    for (const known of KNOWN_STRINGS) {
        const needles = [known, JSON.stringify(known).slice(1, -1), known.replace(/&/g, '&amp;')];
        if (!needles.some((n) => content.includes(n))) {
            problems.push(`The known string "${known}" was not found under content/, so this check cannot vouch for what it reads.`);
        }
    }
    // Most sentences must be visible in the built content, or the check has gone blind (a
    // bundler that re-encodes text, say). Pages no route uses are why it is not all of them.
    const share = sentinels.size === 0 ? 0 : foundInContent / sentinels.size;
    if (sentinels.size < 200) problems.push(`Only ${sentinels.size} sentences were taken from the sources; expected several hundred.`);
    if (share < 0.8) problems.push(`Only ${Math.round(share * 100)}% of the sentences taken from the sources were found under content/; expected most of them.`);

    for (const file of shell) {
        if (file.name.replace(/\\/g, '/').startsWith('assets/') && /^(?:api-|arch-|ui-|quick-start|overview|whats-new|reader)/.test(file.name.slice('assets/'.length))) {
            problems.push(`${file.name} is named like a content unit but is outside content/.`);
        }
    }

    return {
        problems,
        counts: {
            contentFiles: contentFiles.length,
            shellFiles: shell.length,
            units: idsSeen.size,
            sentinels: sentinels.size,
            sentinelsInContent: foundInContent,
        },
    };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
    const dist = resolve(process.argv[2] ?? join(PROJECT, 'dist'));
    if (!existsSync(dist) || !statSync(dist).isDirectory()) {
        console.error(`check-content-split: ${dist} is not a directory. Build the docs first.`);
        process.exit(2);
    }
    const { problems, counts } = checkContentSplit(dist);
    if (problems.length > 0) {
        console.error(`check-content-split: FAILED (${problems.length})`);
        for (const p of problems) console.error(`  - ${p}`);
        process.exit(1);
    }
    console.log(`check-content-split: ok. ${counts.units} content units in ${counts.contentFiles} files; ` +
        `${counts.shellFiles} shell files hold none of ${counts.sentinels} sentences from the sources ` +
        `(${counts.sentinelsInContent} found under content/).`);
}
