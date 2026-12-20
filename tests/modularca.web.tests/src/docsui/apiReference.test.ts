import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
// @ts-expect-error A plain .mjs with no types, shared with scripts/generate-api-reference.mjs.
import { BRITISH_SPELLINGS, assignUnits, britishSpellingsIn, buildReference, categoryOf, cleanText, serializeUnit } from '../../../../modularca.docsui/build/apiReference.mjs';
import {
    accessLabel, categoriesOf, declaresSuccessShape, firstSentence, matches, mergeUnits, typeLabel,
    type ApiOperation,
} from '@docsui/components/apiReference';

/**
 * The generation of the API reference (modularca.docsui/build/apiReference.mjs): every operation
 * lands in exactly one unit, by an explicit map, or the generation fails. The real document is
 * checked by `node scripts/generate-api-reference.mjs --check` in CI; these cases pin the rules on
 * a small one.
 */
const DOCS = resolve(__dirname, '../../../../modularca.docsui');

const access = { access: 'signed-in' };
const doc = {
    paths: {
        '/api/v1/admin/widgets': {
            get: { tags: ['AdminWidget'], summary: 'Lists\r\nwidgets.', 'x-modularca-access': access, responses: { 200: { description: 'OK' } } },
            post: {
                tags: ['AdminWidget'],
                'x-modularca-access': access,
                requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/WidgetRequest' } } } },
                responses: { 200: { description: 'OK', content: { 'application/json': { schema: { $ref: '#/components/schemas/Widget' } } } } },
            },
        },
        '/api/v1/user/widgets': {
            get: { tags: ['UserWidget'], 'x-modularca-access': access, responses: { 200: { description: 'OK' } } },
        },
    },
    components: {
        schemas: {
            Widget: { type: 'object', properties: { id: { type: 'string', format: 'uuid' }, part: { $ref: '#/components/schemas/Part' } } },
            Part: { type: 'string', enum: ['a', 'b'] },
            WidgetRequest: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
            Unused: { type: 'object' },
        },
    },
};
const units = ['api-admin', 'api-self'];
const mapping = { units: { 'api-admin': { controllers: ['AdminWidgetController'] }, 'api-self': { controllers: ['UserWidgetController'] } } };
const noManual = { operations: [] };

describe('API reference generation: every operation in exactly one unit', () => {
    it('assigns by controller and gives each unit only the schemas it reaches', () => {
        const { units: built, problems } = buildReference(doc, mapping, noManual, units);
        expect(problems).toEqual([]);
        expect(built['api-admin'].operations.map((o: ApiOperation) => `${o.method} ${o.path}`)).toEqual(['GET /api/v1/admin/widgets', 'POST /api/v1/admin/widgets']);
        expect(Object.keys(built['api-admin'].schemas)).toEqual(['Part', 'Widget', 'WidgetRequest']);
        expect(built['api-self'].schemas).toEqual({});
        expect(built['api-admin'].operations[0].summary).toBe('Lists widgets.');
    });

    it('fails an operation that no unit names', () => {
        const { problems } = buildReference(doc, { units: { 'api-admin': { controllers: ['AdminWidgetController'] } } }, noManual, units);
        expect(problems.some((p: string) => p.startsWith('GET /api/v1/user/widgets (UserWidgetController) is in no API reference unit'))).toBe(true);
    });

    it('fails an operation named twice, by its controller and by itself', () => {
        const twice = { units: { ...mapping.units, 'api-self': { controllers: ['UserWidgetController'], operations: ['GET /api/v1/admin/widgets'] } } };
        const { problems } = buildReference(doc, twice, noManual, units);
        expect(problems.some((p: string) => p.includes('GET /api/v1/admin/widgets (AdminWidgetController) is mapped twice'))).toBe(true);
    });

    it('fails a controller mapped to two units, and an entry that names nothing', () => {
        const { problems } = assignUnits(
            [{ key: 'GET /a', tag: 'A' }],
            { 'api-admin': { controllers: ['AController', 'GoneController'] }, 'api-self': { controllers: ['AController'], operations: ['GET /gone'] } });
        expect(problems).toContain('The controller AController is mapped to api-admin and to api-self.');
        expect(problems).toContain('api-reference-units.json maps the controller GoneController, which serves no operation in the document.');
        expect(problems).toContain('api-reference-units.json maps the operation GET /gone, which is not in the document.');
    });

    it('fails a unit the catalog does not have, a unit left empty, and an unknown path area', () => {
        const odd = { paths: { ...doc.paths, '/nowhere': { get: { tags: ['UserWidget'], 'x-modularca-access': access, responses: {} } } }, components: doc.components };
        const { problems } = buildReference(odd, { units: { ...mapping.units, 'api-other': { controllers: [] } } }, noManual, [...units, 'api-empty']);
        expect(problems).toContain('api-reference-units.json names "api-other", which is not an API reference unit of the catalog.');
        expect(problems).toContain('The API reference unit "api-empty" has no operation.');
        expect(problems.some((p: string) => p.startsWith('GET /nowhere has no category'))).toBe(true);
    });

    it('adds a hand-kept operation to its unit, and fails one the document has', () => {
        const kept = { unit: 'api-admin', method: 'GET', path: '/health', category: 'Monitoring', summary: 'Probe.', access: { access: 'anonymous' } };
        const ok = buildReference(doc, mapping, { operations: [kept] }, units);
        expect(ok.problems).toEqual([]);
        expect(ok.units['api-admin'].operations.map((o: ApiOperation) => o.path)).toContain('/health');
        const dup = buildReference(doc, mapping, { operations: [{ ...kept, path: '/api/v1/user/widgets', category: 'User' }] }, units);
        expect(dup.problems).toContain('The hand-kept operation GET /api/v1/user/widgets is in the OpenAPI document: remove it from api-reference-manual.json.');
    });

    it('writes the same bytes for the same document', () => {
        const a = buildReference(doc, mapping, noManual, units).units['api-admin'];
        const b = buildReference(JSON.parse(JSON.stringify(doc)), mapping, noManual, units).units['api-admin'];
        expect(serializeUnit(a)).toBe(serializeUnit(b));
        expect(JSON.parse(serializeUnit(a))).toEqual(a);
    });

    it('names a category from the route area, and a cref without its namespace', () => {
        expect(categoryOf('/api/v1/admin/cas')).toBe('Admin');
        expect(categoryOf('/.well-known/est/cacerts')).toBe('Protocols');
        expect(categoryOf('/ocsp/{encoded}')).toBe('Public');
        expect(categoryOf('/elsewhere')).toBeNull();
        const namespaces = new Set(['ModularCA.Shared.Enums']);
        expect(cleanText('See ModularCA.Shared.Enums.StepUpOps.UpdateConfig and M:Foo.Bar.Baz(System.Int32).', namespaces))
            .toBe('See StepUpOps.UpdateConfig and Baz.');
    });

    it('fails a British spelling in a summary, a parameter or a schema field, but not in a quoted value', () => {
        const british = JSON.parse(JSON.stringify(doc));
        british.paths['/api/v1/admin/widgets'].get.summary = 'Lists widgets by organisation.';
        british.paths['/api/v1/admin/widgets'].get.parameters = [{ name: 'state', in: 'query', description: 'Only widgets in this state; `Cancelled` and "Cancelled" are stored values.' }];
        british.components.schemas.WidgetRequest.properties.name.description = 'The name, as labelled.';
        const { problems } = buildReference(british, mapping, noManual, units);
        expect(problems).toEqual([
            'GET /api/v1/admin/widgets says "organisation": write "organization" (the reference uses American spelling).',
            'the schema WidgetRequest says "labelled": write "labeled" (the reference uses American spelling).',
        ]);
        expect(britishSpellingsIn('Cancelled at the Centre; KeyCeremonyCancelled is an identifier.')).toEqual([['Cancelled', 'canceled'], ['Centre', 'center']]);
        for (const [british, american] of Object.entries(BRITISH_SPELLINGS)) {
            expect(britishSpellingsIn(american as string), `${british} -> ${american}`).toEqual([]);
        }
    });

    it('keeps the checked-in map and the hand-kept list readable as JSON', () => {
        const map = JSON.parse(readFileSync(resolve(DOCS, 'build/api-reference-units.json'), 'utf8'));
        expect(Object.keys(map.units).every((id) => id.startsWith('api-'))).toBe(true);
        const manual = JSON.parse(readFileSync(resolve(DOCS, 'build/api-reference-manual.json'), 'utf8'));
        expect(manual.operations.map((o: { method: string; path: string }) => `${o.method} ${o.path}`).sort())
            .toEqual(['GET /health', 'GET /health/live', 'GET /health/ready', 'GET /metrics']);
    });
});

describe('API reference page: what a card and the search show', () => {
    const op = (over: Partial<ApiOperation>): ApiOperation => ({ method: 'GET', path: '/api/v1/user/x', category: 'User', ...over });

    it('labels types, access and the first sentence', () => {
        expect(typeLabel({ type: 'string', format: 'uuid' })).toBe('string (uuid)');
        expect(typeLabel({ type: 'array', items: { ref: 'ModularCA.API.Controllers.v1.User.ParseCsrRequest' } })).toBe('ParseCsrRequest[]');
        expect(typeLabel({ type: 'object', additionalProperties: { type: 'string' } })).toBe('map of string');
        expect(accessLabel({ access: 'anonymous' })).toBe('No sign-in');
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'CaAdmin' }], capabilities: [{ capability: 'cert.request', on: 'AnyCa' }] }))
            .toBe('CaAdmin + cert.request');
        expect(firstSentence('Lists widgets. Then more.\n\nAnother paragraph.')).toBe('Lists widgets.');
    });

    it('says whether a success response shape is declared', () => {
        expect(declaresSuccessShape(op({ responses: [{ status: '200', description: 'OK' }] }))).toBe(false);
        expect(declaresSuccessShape(op({ responses: [{ status: '200', schema: { ref: 'X' } }] }))).toBe(true);
        expect(declaresSuccessShape(op({ responses: [{ status: '400', schema: { ref: 'X' } }] }))).toBe(false);
    });

    it('searches path, summary and category, filters by category, and merges parts', () => {
        const a = op({ path: '/api/v1/user/certs', summary: 'Lists certificates.' });
        const b = op({ path: '/api/v1/admin/cas', category: 'Admin', summary: 'Lists CAs.' });
        expect(matches(a, 'CERTIFICATES', null)).toBe(true);
        expect(matches(b, 'admin', null)).toBe(true);
        expect(matches(b, '', 'User')).toBe(false);
        const merged = mergeUnits([{ operations: [a], schemas: { X: {} } }, { operations: [b], schemas: { Y: {} } }]);
        // One list in path order, whichever part an operation came from.
        expect(merged.operations).toEqual([b, a]);
        expect(Object.keys(merged.schemas)).toEqual(['X', 'Y']);
        expect(categoriesOf(merged.operations)).toEqual(['Admin', 'User']);
    });
});
