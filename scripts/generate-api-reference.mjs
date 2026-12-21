#!/usr/bin/env node
/*
 * Generates the documentation's API reference from the API's own OpenAPI document.
 *
 * The document is built from the compiled controllers with the host's generator settings
 * (ModularCA.API/Startup/ApiSwagger.cs), with no server and no database, by the small tool in
 * tools/ModularCA.OpenApiExport. The reference does not depend on the setting that turns on the
 * interactive /swagger page: it ships in every install, read-only.
 *
 * What it writes: modularca.docsui/src/data/api-reference/<unit id>.json, one file per API
 * reference content unit of the docs catalog (modularca.docsui/src/docs/catalog.ts). Each unit is
 * built and served as its own gated content file, so an operation is readable only by the
 * audiences of the unit it is in. Which unit that is comes from
 * modularca.docsui/build/api-reference-units.json; an operation in no unit, or in two, fails.
 * Operations the host maps outside a controller are kept by hand in
 * modularca.docsui/build/api-reference-manual.json and added to their unit.
 *
 * The output carries no version and no timestamp, so it changes only when the API does.
 *
 * Usage
 * -----
 *   node scripts/generate-api-reference.mjs                  build the tool, export, write
 *   node scripts/generate-api-reference.mjs --check          exit 1 if the output would change (CI)
 *   node scripts/generate-api-reference.mjs --openapi <file> use an exported document instead
 *   node scripts/generate-api-reference.mjs --no-build       run the tool as last built
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReference, serializeUnit } from '../modularca.docsui/build/apiReference.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DOCS = join(ROOT, 'modularca.docsui');
const OUT_DIR = join(DOCS, 'src', 'data', 'api-reference');
const TOOL = join(ROOT, 'tools', 'ModularCA.OpenApiExport');
const TOOL_DLL = join(TOOL, 'bin', 'Debug', 'net10.0', 'ModularCA.OpenApiExport.dll');

const args = process.argv.slice(2);
const CHECK = args.includes('--check');
const NO_BUILD = args.includes('--no-build');
const openapiArg = args.includes('--openapi') ? args[args.indexOf('--openapi') + 1] : undefined;

const read = (path) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

function fail(message) {
    console.error(`generate-api-reference: ${message}`);
    process.exit(1);
}

function run(command, commandArgs) {
    const result = spawnSync(command, commandArgs, { cwd: ROOT, stdio: 'inherit', shell: false });
    if (result.error) fail(`could not run ${command}: ${result.error.message}`);
    if (result.status !== 0) fail(`${command} ${commandArgs.join(' ')} exited with ${result.status}.`);
}

/** The OpenAPI document: from --openapi, or exported by the tool into a temporary file. */
function loadDocument() {
    if (openapiArg) return JSON.parse(readFileSync(resolve(openapiArg), 'utf8'));
    if (!NO_BUILD) run('dotnet', ['build', join(TOOL, 'ModularCA.OpenApiExport.csproj'), '-c', 'Debug', '-nologo', '-v', 'q']);
    if (!existsSync(TOOL_DLL)) fail(`${relative(ROOT, TOOL_DLL)} is missing; build it or drop --no-build.`);
    const dir = mkdtempSync(join(tmpdir(), 'mca-openapi-'));
    try {
        const file = join(dir, 'openapi.json');
        run('dotnet', [TOOL_DLL, file]);
        return JSON.parse(readFileSync(file, 'utf8'));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

/**
 * The API reference units of the catalog and each one's audiences, read from its source as the
 * content-split check reads the units: every entry of CONTENT_AUDIENCES names one of the
 * catalog's audience lists (`const NAME: readonly Audience[] = [...]`, or AUDIENCES itself).
 */
function apiUnits() {
    const source = read(join(DOCS, 'src', 'docs', 'catalog.ts'));
    const lists = {};
    for (const m of source.matchAll(/^(?:export )?const ([A-Z_]+): readonly Audience\[\] = (\[[^\]]*\]|[A-Z_]+);/gm)) {
        lists[m[1]] = m[2].startsWith('[') ? [...m[2].matchAll(/'([a-z]+)'/g)].map((a) => a[1]) : lists[m[2]];
    }
    const block = source.slice(source.indexOf('export const CONTENT_AUDIENCES'), source.indexOf('} as const satisfies'));
    const audiences = {};
    for (const m of block.matchAll(/^\s*'([a-z0-9-]+)':\s*([A-Z_]+),/gm)) {
        if (!m[1].startsWith('api-')) continue;
        if (!Array.isArray(lists[m[2]]) || lists[m[2]].length === 0) fail(`the audiences ${m[2]} of ${m[1]} were not read from src/docs/catalog.ts.`);
        audiences[m[1]] = lists[m[2]];
    }
    const ids = [...block.matchAll(/^\s*'([a-z0-9-]+)':/gm)].map((m) => m[1]).filter((id) => id.startsWith('api-'));
    if (ids.length === 0) fail('no API reference unit was read from src/docs/catalog.ts.');
    for (const id of ids) if (!audiences[id]) fail(`the audiences of ${id} were not read from src/docs/catalog.ts.`);
    return { ids, audiences };
}

/** The namespaces the product's C# sources declare, so a summary can name a type without one. */
function sourceNamespaces() {
    const namespaces = new Set();
    const walk = (dir) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
            if (entry.isDirectory()) {
                if (!['bin', 'obj', 'node_modules', 'wwwroot'].includes(entry.name)) walk(join(dir, entry.name));
            } else if (entry.name.endsWith('.cs')) {
                for (const m of read(join(dir, entry.name)).matchAll(/^\s*namespace\s+([A-Za-z0-9_.]+)/gm)) namespaces.add(m[1]);
            }
        }
    };
    for (const entry of readdirSync(ROOT, { withFileTypes: true })) {
        if (entry.isDirectory() && entry.name.startsWith('ModularCA.')) walk(join(ROOT, entry.name));
    }
    return namespaces;
}

const document = loadDocument();
const mapping = JSON.parse(read(join(DOCS, 'build', 'api-reference-units.json')));
const manual = JSON.parse(read(join(DOCS, 'build', 'api-reference-manual.json')));
const { ids: unitIds, audiences } = apiUnits();
const { units, problems, stats } = buildReference(document, mapping, manual, unitIds, { namespaces: sourceNamespaces(), audiences });

if (problems.length > 0) {
    console.error(`generate-api-reference: FAILED (${problems.length})`);
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
}

const wanted = new Map(unitIds.map((id) => [`${id}.json`, serializeUnit(units[id])]));
const present = existsSync(OUT_DIR) ? readdirSync(OUT_DIR).filter((f) => f.endsWith('.json')) : [];
const stale = [];
for (const [name, text] of wanted) {
    const path = join(OUT_DIR, name);
    if (!existsSync(path) || read(path) !== text) stale.push(name);
}
const extra = present.filter((name) => !wanted.has(name));
const bytes = [...wanted.values()].reduce((n, t) => n + Buffer.byteLength(t), 0);
const summary = `${stats.operations} operations (${stats.documented} from the OpenAPI document, ${stats.manual} kept by hand) ` +
    `in ${wanted.size} units, ${(bytes / 1024).toFixed(0)} KB; ${stats.withoutSuccessShape} declare no success response shape.`;

if (CHECK) {
    if (stale.length > 0 || extra.length > 0) {
        console.error('generate-api-reference: the API reference is out of date. Run: node scripts/generate-api-reference.mjs');
        for (const name of stale) console.error(`  - ${relative(ROOT, join(OUT_DIR, name))} would change`);
        for (const name of extra) console.error(`  - ${relative(ROOT, join(OUT_DIR, name))} is not a unit's and would be removed`);
        process.exit(1);
    }
    console.log(`generate-api-reference: up to date. ${summary}`);
} else {
    mkdirSync(OUT_DIR, { recursive: true });
    for (const name of stale) writeFileSync(join(OUT_DIR, name), wanted.get(name));
    for (const name of extra) unlinkSync(join(OUT_DIR, name));
    console.log(`generate-api-reference: ${stale.length + extra.length === 0 ? 'nothing to change' : `wrote ${stale.length}, removed ${extra.length}`}. ${summary}`);
}
