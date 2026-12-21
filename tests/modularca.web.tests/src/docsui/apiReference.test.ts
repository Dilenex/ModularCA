import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
// @ts-expect-error A plain .mjs with no types, shared with scripts/generate-api-reference.mjs.
import { ANY_ACCOUNT_BADGE, BRITISH_SPELLINGS, REQUESTER_CAPABILITY, accessRuleProblems, admitsAnyAccount, admitsRequesters, assignUnits, britishSpellingsIn, buildReference, categoryOf, cleanText, declaresSuccessShape as builtDeclaresSuccessShape, requesterUnitProblems, serializeUnit } from '../../../../modularca.docsui/build/apiReference.mjs';
import {
    accessLabel, categoriesOf, declaresSuccessShape, firstSentence, matches, mergeUnits, typeLabel,
    type ApiOperation, type ApiReferenceUnit,
} from '@docsui/components/apiReference';
import { CONTENT_AUDIENCES } from '@docsui/docs/catalog';

/**
 * The generation of the API reference (modularca.docsui/build/apiReference.mjs): every operation
 * lands in exactly one unit, by an explicit map, or the generation fails. The real document is
 * checked by `node scripts/generate-api-reference.mjs --check` in CI; these cases pin the rules on
 * a small one.
 */
const DOCS = resolve(__dirname, '../../../../modularca.docsui');

const access = { access: 'restricted', policies: [{ name: 'CaUser' }] };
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

    it('fails an admin or user operation that demands only a sign-in and declares no rule', () => {
        const signedIn = { access: 'signed-in' };
        const rule = { badge: 'System administrator', text: 'A system administrator. 403 otherwise.' };
        expect(accessRuleProblems('PUT /api/v1/admin/widgets', '/api/v1/admin/widgets', signedIn)).toEqual([
            'PUT /api/v1/admin/widgets has a plain [Authorize] and declares no rule: put [AccessRule("badge", "rule.")] on the action, naming who its code lets call it (or that any signed-in account may).',
        ]);
        expect(accessRuleProblems('POST /api/v1/user/ssh/sign-user', '/api/v1/user/ssh/sign-user', signedIn)).toHaveLength(1);
        expect(accessRuleProblems('PUT /api/v1/admin/widgets', '/api/v1/admin/widgets', { ...signedIn, rule })).toEqual([]);
        expect(accessRuleProblems('GET /api/v1/me', '/api/v1/me', signedIn)).toEqual([]);
        expect(accessRuleProblems('GET /api/v1/admin/widgets', '/api/v1/admin/widgets', access)).toEqual([]);

        const open = JSON.parse(JSON.stringify(doc));
        open.paths['/api/v1/admin/widgets'].get['x-modularca-access'] = signedIn;
        expect(buildReference(open, mapping, noManual, units).problems.some((p: string) => p.startsWith('GET /api/v1/admin/widgets has a plain [Authorize]'))).toBe(true);
        open.paths['/api/v1/admin/widgets'].get['x-modularca-access'] = { ...signedIn, rule };
        const built = buildReference(open, mapping, noManual, units);
        expect(built.problems).toEqual([]);
        expect(built.units['api-admin'].operations[0].access).toEqual({ access: 'signed-in', rule });
    });

    it('fails a rule beside a policy, a badge out of shape, a text that is no sentence, and a British spelling in a rule', () => {
        const key = 'GET /api/v1/admin/widgets';
        const path = '/api/v1/admin/widgets';
        expect(accessRuleProblems(key, path, { ...access, rule: { badge: 'Admin', text: 'An admin.' } }))
            .toEqual([`${key} declares a rule, but its attributes already say who may call it (restricted): drop the [AccessRule].`]);
        expect(accessRuleProblems(key, path, { access: 'signed-in', rule: { badge: 'x'.repeat(33), text: 'An admin.' } })).toHaveLength(1);
        expect(accessRuleProblems(key, path, { access: 'signed-in', rule: { badge: 'Admin.', text: 'An admin.' } })).toHaveLength(1);
        expect(accessRuleProblems(key, path, { access: 'signed-in', rule: { badge: 'Admin', text: 'an admin' } })).toHaveLength(1);

        const british = JSON.parse(JSON.stringify(doc));
        british.paths[path].get['x-modularca-access'] = { access: 'signed-in', rule: { badge: 'Authorised caller', text: 'A caller of the organisation.' } };
        expect(buildReference(british, mapping, noManual, units).problems).toEqual([
            `${key} says "Authorised": write "authorized" (the reference uses American spelling).`,
            `${key} says "organisation": write "organization" (the reference uses American spelling).`,
        ]);
    });

    it('declares a rule for every checked-in admin and user operation that demands only a sign-in, and keeps an administrator-only rule out of a wider unit', () => {
        const ids = Object.keys(CONTENT_AUDIENCES).filter((id) => id.startsWith('api-'));
        let declared = 0;
        for (const id of ids) {
            const unit = JSON.parse(readFileSync(resolve(DOCS, `src/data/api-reference/${id}.json`), 'utf8')) as ApiReferenceUnit;
            for (const op of unit.operations) {
                expect(accessRuleProblems(`${op.method} ${op.path}`, op.path, op.access), id).toEqual([]);
                const badge = op.access?.rule?.badge;
                if (!badge) continue;
                declared++;
                // A rule whose badge names only an administrator's right is read by administrators only.
                if (badge === 'System administrator' || /^ca\.manage (in|at) /.test(badge)) {
                    expect(CONTENT_AUDIENCES[id as keyof typeof CONTENT_AUDIENCES], `${op.method} ${op.path} in ${id}`).toEqual(['administrator']);
                }
            }
        }
        expect(declared).toBeGreaterThan(0);
    });

    it('tells an operation a requester may call from one they may not', () => {
        const request = { access: 'signed-in', rule: { badge: 'cert.request on the CA', text: 'A holder of cert.request on the CA.' } };
        expect(admitsRequesters(request)).toBe(true);
        expect(admitsRequesters({ access: 'restricted', policies: [{ name: 'CaUser', capability: 'cert.request', scope: 'ca' }] })).toBe(true);
        expect(admitsRequesters({ access: 'restricted', capabilities: [{ capability: 'cert.request', on: 'Ca' }] })).toBe(true);
        // cert.view is every template's; a second demand, a role or another badge is not a requester's.
        expect(admitsRequesters({ access: 'restricted', policies: [{ name: 'CaAuditor', capability: 'cert.view', scope: 'ca' }] })).toBe(false);
        expect(admitsRequesters({ access: 'restricted', policies: [{ name: 'CaUser', capability: 'cert.request' }, { name: 'CaAdmin', capability: 'ca.manage' }] })).toBe(false);
        expect(admitsRequesters({ access: 'restricted', roles: ['Admin'], policies: [{ name: 'CaUser', capability: 'cert.request' }] })).toBe(false);
        expect(admitsRequesters({ access: 'signed-in', rule: { badge: 'cert.revoke in the space', text: 'A holder of cert.revoke.' } })).toBe(false);
        expect(admitsRequesters({ access: 'signed-in', rule: { badge: 'cert.requests', text: 'Not a capability.' } })).toBe(false);
        expect(admitsRequesters({ access: 'anonymous' })).toBe(false);
        expect(admitsRequesters(undefined)).toBe(false);
        expect(REQUESTER_CAPABILITY).toBe('cert.request');
    });

    it('fails an operation open to a requester in a unit requesters cannot read, given the units\' audiences', () => {
        const key = 'POST /api/v1/user/widgets';
        const request = { access: 'signed-in', rule: { badge: 'cert.request on the CA', text: 'A holder of cert.request on the CA.' } };
        expect(requesterUnitProblems(key, request, 'api-admin', ['administrator'])).toEqual([
            `${key} is open to a holder of cert.request, but its unit api-admin is not read by requesters: map it to a unit they read (a "-self" part).`,
        ]);
        expect(requesterUnitProblems(key, request, 'api-self', ['administrator', 'requester'])).toEqual([]);
        expect(requesterUnitProblems(key, request, 'api-admin', undefined)).toEqual([]);

        const userAccess = { access: 'restricted', policies: [{ name: 'CaUser', capability: 'cert.request', scope: 'ca' }] };
        const open = JSON.parse(JSON.stringify(doc));
        open.paths['/api/v1/user/widgets'].get['x-modularca-access'] = userAccess;
        const audiences = { 'api-admin': ['administrator'], 'api-self': ['administrator', 'operator', 'auditor', 'requester'] };
        expect(buildReference(open, mapping, noManual, units, { audiences }).problems).toEqual([]);
        const misplaced = { units: { 'api-admin': { controllers: ['AdminWidgetController', 'UserWidgetController'] } } };
        expect(buildReference(open, misplaced, noManual, ['api-admin'], { audiences }).problems).toEqual([
            'GET /api/v1/user/widgets is open to a holder of cert.request, but its unit api-admin is not read by requesters: map it to a unit they read (a "-self" part).',
        ]);
        // Without the audiences, as before.
        expect(buildReference(open, misplaced, noManual, ['api-admin']).problems).toEqual([]);
    });

    it('documents every checked-in operation open to a requester where a requester reads it, SSH signing included', () => {
        let open = 0;
        for (const id of Object.keys(CONTENT_AUDIENCES).filter((u) => u.startsWith('api-'))) {
            const unit = JSON.parse(readFileSync(resolve(DOCS, `src/data/api-reference/${id}.json`), 'utf8')) as ApiReferenceUnit;
            for (const op of unit.operations) {
                if (!admitsRequesters(op.access)) continue;
                open++;
                expect(CONTENT_AUDIENCES[id as keyof typeof CONTENT_AUDIENCES], `${op.method} ${op.path} in ${id}`).toContain('requester');
            }
        }
        expect(open).toBeGreaterThan(0);
        const self = JSON.parse(readFileSync(resolve(DOCS, 'src/data/api-reference/api-ssh-ca-self.json'), 'utf8')) as ApiReferenceUnit;
        expect(self.operations.map((o) => `${o.method} ${o.path}`)).toContain('POST /api/v1/user/ssh/sign-user');
        expect(self.operations.every((o) => o.path.startsWith('/api/v1/user/ssh/'))).toBe(true);
    });

    it('tells an operation any signed-in account may call from one its code narrows', () => {
        expect(ANY_ACCOUNT_BADGE).toBe('Signed in');
        expect(admitsAnyAccount({ access: 'signed-in' })).toBe(true);
        expect(admitsAnyAccount({ access: 'signed-in', rule: { badge: 'Signed in', text: 'Any signed-in account.' } })).toBe(true);
        expect(admitsAnyAccount({ access: 'signed-in', rule: { badge: 'Signed in, filtered', text: 'Any signed-in account; filtered.' } })).toBe(true);
        expect(admitsAnyAccount({ access: 'signed-in', rule: { badge: 'Signed in as the owner', text: 'Not any account.' } })).toBe(false);
        expect(admitsAnyAccount({ access: 'signed-in', rule: { badge: 'System administrator', text: 'A system administrator.' } })).toBe(false);
        expect(admitsAnyAccount({ access: 'restricted', policies: [{ name: 'SystemAdmin' }] })).toBe(false);
        expect(admitsAnyAccount({ access: 'anonymous' })).toBe(false);
        expect(admitsAnyAccount(undefined)).toBe(false);
    });

    it('fails an operation open to any signed-in account in a unit requesters cannot read', () => {
        const key = 'GET /api/v1/admin/widgets';
        const signedIn = { access: 'signed-in', rule: { badge: 'Signed in', text: 'Any signed-in account.' } };
        expect(requesterUnitProblems(key, signedIn, 'api-admin', ['administrator', 'operator'])).toEqual([
            `${key} is open to any signed-in account, but its unit api-admin is not read by requesters: map it to a unit they read (a "-self" part).`,
        ]);
        expect(requesterUnitProblems(key, signedIn, 'api-self', ['administrator', 'requester'])).toEqual([]);
        expect(requesterUnitProblems(key, { access: 'signed-in', rule: { badge: 'System administrator', text: 'A system administrator.' } }, 'api-admin', ['administrator'])).toEqual([]);

        const open = JSON.parse(JSON.stringify(doc));
        open.paths['/api/v1/admin/widgets'].get['x-modularca-access'] = signedIn;
        const audiences = { 'api-admin': ['administrator'], 'api-self': ['administrator', 'operator', 'auditor', 'requester'] };
        expect(buildReference(open, mapping, noManual, units, { audiences }).problems).toEqual([
            'GET /api/v1/admin/widgets is open to any signed-in account, but its unit api-admin is not read by requesters: map it to a unit they read (a "-self" part).',
        ]);
    });

    it('documents every checked-in operation open to any signed-in account where a requester reads it', () => {
        const found: string[] = [];
        for (const id of Object.keys(CONTENT_AUDIENCES).filter((u) => u.startsWith('api-'))) {
            const unit = JSON.parse(readFileSync(resolve(DOCS, `src/data/api-reference/${id}.json`), 'utf8')) as ApiReferenceUnit;
            for (const op of unit.operations) {
                if (!admitsAnyAccount(op.access)) continue;
                found.push(`${op.method} ${op.path} ${id}`);
                expect(CONTENT_AUDIENCES[id as keyof typeof CONTENT_AUDIENCES], `${op.method} ${op.path} in ${id}`).toContain('requester');
            }
        }
        for (const placed of [
            'GET /api/v1/admin/authorities/key-defaults api-ca-management-self',
            'GET /api/v1/admin/ceremonies api-ca-management-self',
            'GET /api/v1/admin/instance-mode api-system-self',
            'GET /api/v1/version api-system-self',
        ]) expect(found).toContain(placed);
    });

    it('reads each unit\'s audiences from the catalog in the generator', () => {
        const script = readFileSync(resolve(DOCS, '../scripts/generate-api-reference.mjs'), 'utf8');
        expect(script).toContain('buildReference(document, mapping, manual, unitIds, { namespaces: sourceNamespaces(), audiences });');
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
        expect(accessLabel({ access: 'signed-in' })).toBe('Signed in');
        expect(accessLabel({ access: 'signed-in', rule: { badge: 'ca.manage in the space', text: 'A holder of ca.manage.' } })).toBe('ca.manage in the space');
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'CaAdmin', capability: 'ca.manage', scope: 'ca' }], capabilities: [{ capability: 'cert.request', on: 'AnyCa' }] }))
            .toBe('ca.manage on the CA + cert.request on any CA');
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'SystemAdmin', capability: 'system.manage', scope: 'system' }] })).toBe('System administrator');
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'SystemOperator', capability: 'ca.manage', scope: 'system' }] })).toBe('ca.manage at system scope');
        expect(accessLabel({ access: 'restricted', capabilities: [{ capability: 'ca.manage', on: 'Whitelists' }] })).toBe('ca.manage');
        expect(accessLabel({ access: 'restricted', policies: [{ name: 'Unlisted' }] })).toBe('Unlisted');
        expect(firstSentence('Lists widgets. Then more.\n\nAnother paragraph.')).toBe('Lists widgets.');
    });

    it('says whether a success response shape is declared', () => {
        expect(declaresSuccessShape(op({ responses: [{ status: '200', description: 'OK' }] }))).toBe(false);
        expect(declaresSuccessShape(op({ responses: [{ status: '200', schema: { ref: 'X' } }] }))).toBe(true);
        expect(declaresSuccessShape(op({ responses: [{ status: '400', schema: { ref: 'X' } }] }))).toBe(false);
        // A file or text body counts by its schema; a 204 has no body to declare.
        expect(declaresSuccessShape(op({ responses: [{ status: '200', contentTypes: ['application/pkix-cert'], schema: { type: 'string', format: 'binary' } }] }))).toBe(true);
        expect(declaresSuccessShape(op({ responses: [{ status: '204', description: 'No Content' }] }))).toBe(true);
        expect(declaresSuccessShape(op({ responses: [{ status: '202', description: 'Accepted' }] }))).toBe(false);
        // The generator counts the same way.
        for (const responses of [[{ status: '200' }], [{ status: '204' }], [{ status: '200', schema: { type: 'string' } }], [{ status: '202' }]]) {
            expect(builtDeclaresSuccessShape({ responses })).toBe(declaresSuccessShape(op({ responses })));
        }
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
