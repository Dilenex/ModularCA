// Turns the API's OpenAPI document into the documentation's API reference: one JSON file per
// API reference content unit (src/data/api-reference/<unit id>.json), each holding only the
// operations of that unit and the schemas they reach. The units, and who may read each, are the
// catalog's (src/docs/catalog.ts); the build serves each file only to a ticket with one of its
// audiences, so an operation's unit decides who can read it.
//
// Which unit an operation belongs to is said explicitly in api-reference-units.json, by
// controller or by operation, and an operation that lands in no unit or in two fails the
// generation: nothing reaches a wider audience by default, and nothing silently drops out. A
// British spelling in any text the reference shows fails it too (BRITISH_SPELLINGS), and so does
// an operation in DECLARED_RULE_AREAS whose attributes demand only a sign-in and that declares no
// rule of its own (accessRuleProblems), and so does an operation open to a requester, or to any
// signed-in account, in a unit a requester cannot read (requesterUnitProblems).
//
// Pure functions only; scripts/generate-api-reference.mjs reads and writes the files.

/** The methods the reference shows, in the order a resource's operations are listed. */
export const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

/** The first path segment (after /api/v1) of each category. */
const CATEGORY_OF_SEGMENT = {
    admin: 'Admin',
    auth: 'Auth',
    account: 'User',
    me: 'User',
    user: 'User',
    public: 'Public',
    ca: 'Public',
    crl: 'Public',
    ocsp: 'Public',
    tsa: 'Public',
    ssh: 'Public',
    setup: 'Setup',
    integration: 'Integration',
    acme: 'Protocols',
    est: 'Protocols',
    '.well-known': 'Protocols',
    scep: 'Protocols',
    cmp: 'Protocols',
    msae: 'Protocols',
    version: 'Monitoring',
    health: 'Monitoring',
    metrics: 'Monitoring',
};

/** The category of a path, from its first segment after an optional /api/v1; null for an unknown one. */
export function categoryOf(path) {
    const segments = path.split('/').filter(Boolean);
    const first = segments[0] === 'api' && /^v\d+$/.test(segments[1] ?? '') ? segments[2] : segments[0];
    return CATEGORY_OF_SEGMENT[first ?? ''] ?? null;
}

/** The key of an operation in the unit map and in problem messages: `METHOD /path`. */
export const keyOf = (method, path) => `${method.toUpperCase()} ${path}`;

/**
 * XML doc text as Swashbuckle passes it: source line breaks inside a paragraph, a cref written
 * with its namespace (`ModularCA.Shared.Enums.StepUpOps.UpdateConfig`), and one it could not
 * resolve as `M:Namespace.Type.Member(Args)`. Joins the lines of a paragraph, keeps blank-line
 * paragraph breaks, and names a cref without its namespace (`StepUpOps.UpdateConfig`), or by its
 * last segment when the namespaces are not known.
 *
 * @param {string | undefined} text
 * @param {ReadonlySet<string>} [namespaces] The namespaces the C# sources declare.
 */
export function cleanText(text, namespaces = new Set()) {
    if (typeof text !== 'string') return undefined;
    const withoutNamespace = (full) => {
        const segments = full.replace(/`+\d+/g, '').split('.');
        for (let i = segments.length - 1; i > 0; i--) {
            if (namespaces.has(segments.slice(0, i).join('.'))) return segments.slice(i).join('.');
        }
        return segments[segments.length - 1];
    };
    const cleaned = text
        .replace(/\r\n?/g, '\n')
        .replace(/\b[TMPFE]:([A-Za-z_][A-Za-z0-9_`]*(?:\.[A-Za-z_][A-Za-z0-9_`]*)*)(\([^)]*\))?/g, (_m, full) => withoutNamespace(full))
        .replace(/\bModularCA(?:\.[A-Za-z_][A-Za-z0-9_]*)+/g, (full) => withoutNamespace(full))
        .split(/\n[ \t]*\n/)
        .map((p) => p.split('\n').map((l) => l.trim()).filter(Boolean).join(' '))
        .filter(Boolean)
        .join('\n\n')
        .trim();
    return cleaned.length > 0 ? cleaned : undefined;
}

const REF = '#/components/schemas/';

/** A schema reduced to what the page shows; a reference becomes `{ ref: name }`. */
export function compactSchema(schema, clean = cleanText) {
    if (!schema || typeof schema !== 'object') return undefined;
    if (typeof schema.$ref === 'string') return { ref: schema.$ref.startsWith(REF) ? schema.$ref.slice(REF.length) : schema.$ref };
    const out = {};
    if (schema.type !== undefined) out.type = schema.type;
    if (schema.format) out.format = schema.format;
    if (schema.nullable === true) out.nullable = true;
    if (Array.isArray(schema.enum)) out.enum = schema.enum;
    const description = clean(schema.description);
    if (description) out.description = description;
    if (schema.items) out.items = compactSchema(schema.items, clean);
    if (schema.properties && typeof schema.properties === 'object') {
        out.properties = {};
        for (const [name, property] of Object.entries(schema.properties)) out.properties[name] = compactSchema(property, clean) ?? {};
    }
    if (Array.isArray(schema.required) && schema.required.length > 0) out.required = schema.required;
    if (schema.additionalProperties === true) out.additionalProperties = true;
    else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') out.additionalProperties = compactSchema(schema.additionalProperties, clean);
    for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
        if (Array.isArray(schema[combiner])) out[combiner] = schema[combiner].map((s) => compactSchema(s, clean) ?? {});
    }
    return out;
}

/** The named schemas a compact schema refers to, directly or through others. */
function collectRefs(schema, components, into) {
    if (!schema || typeof schema !== 'object') return;
    if (Array.isArray(schema)) { for (const s of schema) collectRefs(s, components, into); return; }
    if (typeof schema.ref === 'string') {
        if (!into.has(schema.ref) && components[schema.ref]) {
            into.add(schema.ref);
            collectRefs(components[schema.ref], components, into);
        }
        return;
    }
    for (const [key, value] of Object.entries(schema)) {
        if (key === 'enum' || key === 'required') continue;
        if (key === 'properties') { for (const p of Object.values(value)) collectRefs(p, components, into); continue; }
        if (value && typeof value === 'object') collectRefs(value, components, into);
    }
}

/** The content of a request body or a response: its media types and the first schema among them. */
function compactContent(content, clean) {
    if (!content || typeof content !== 'object') return {};
    const types = Object.keys(content);
    if (types.length === 0) return {};
    const preferred = types.find((t) => t === 'application/json' && content[t]?.schema) ?? types.find((t) => content[t]?.schema);
    const schema = preferred ? compactSchema(content[preferred].schema, clean) : undefined;
    return { contentTypes: types, ...(schema ? { schema } : {}) };
}

/** The access record the API's AccessRecordFilter wrote, passed through as it is. */
function accessOf(operation) {
    const record = operation['x-modularca-access'];
    return record && typeof record === 'object' ? record : undefined;
}

/**
 * The path prefixes where "any signed-in account" is implausible: an operation there whose
 * attributes demand only a sign-in (a plain [Authorize]) checks rights in its own code, so it must
 * declare its rule with [AccessRule], even when that rule is "any signed-in account".
 */
export const DECLARED_RULE_AREAS = ['/api/v1/admin/', '/api/v1/user/'];

/** The longest badge a declared rule may have (AccessRuleAttribute.MaxBadgeLength). */
export const MAX_RULE_BADGE_LENGTH = 32;

/**
 * The problems with an operation's access record and declared rule: a rule missing where
 * DECLARED_RULE_AREAS needs one, a rule beside attributes that already say who may call it, and a
 * badge or text out of shape.
 *
 * @param {string} key `METHOD /path`.
 * @param {string} path
 * @param {{ access?: string, rule?: { badge?: unknown, text?: unknown } } | undefined} access
 * @returns {string[]}
 */
export function accessRuleProblems(key, path, access) {
    if (!access) return [];
    const rule = access.rule;
    if (!rule) {
        return access.access === 'signed-in' && DECLARED_RULE_AREAS.some((prefix) => path.startsWith(prefix))
            ? [`${key} has a plain [Authorize] and declares no rule: put [AccessRule("badge", "rule.")] on the action, naming who its code lets call it (or that any signed-in account may).`]
            : [];
    }
    const problems = [];
    if (access.access !== 'signed-in') problems.push(`${key} declares a rule, but its attributes already say who may call it (${access.access}): drop the [AccessRule].`);
    if (typeof rule.badge !== 'string' || rule.badge.trim() === '' || rule.badge.length > MAX_RULE_BADGE_LENGTH || /[.;]$/.test(rule.badge)) {
        problems.push(`${key} has a rule badge that is empty, over ${MAX_RULE_BADGE_LENGTH} characters or ends in punctuation.`);
    }
    if (typeof rule.text !== 'string' || !/^[A-Z].*\.$/s.test(rule.text.trim())) problems.push(`${key} has a rule text that is not a sentence starting with a capital and ending with a period.`);
    return problems;
}

/** The capability that makes an account a requester (the Requester role template's cert.request). */
export const REQUESTER_CAPABILITY = 'cert.request';

/**
 * Whether an operation's access record lets a requester call it: its declared rule's badge names
 * REQUESTER_CAPABILITY, or every policy and capability its attributes demand is that one (no
 * role). cert.view is left out: every role template holds it, and the actions it guards narrow
 * their answers in code.
 *
 * @param {{ access?: string, policies?: { capability?: string }[], roles?: string[], capabilities?: { capability?: string }[], rule?: { badge?: unknown } } | undefined} access
 * @returns {boolean}
 */
export function admitsRequesters(access) {
    if (!access) return false;
    const named = new RegExp(`(^|[^a-z.])${REQUESTER_CAPABILITY.replace('.', '\\.')}($|[^a-z.])`);
    if (typeof access.rule?.badge === 'string' && named.test(access.rule.badge)) return true;
    if (access.access !== 'restricted' || (access.roles?.length ?? 0) > 0) return false;
    const demanded = [...(access.policies ?? []), ...(access.capabilities ?? [])].map((p) => p.capability);
    return demanded.length > 0 && demanded.every((c) => c === REQUESTER_CAPABILITY);
}

/** The badge a declared rule opens with when its code admits any signed-in account: "Signed in", "Signed in, filtered". */
export const ANY_ACCOUNT_BADGE = 'Signed in';

/**
 * Whether an operation's access record lets any signed-in account call it: its attributes demand
 * only a sign-in, and it declares no rule (outside DECLARED_RULE_AREAS) or a rule whose badge is
 * ANY_ACCOUNT_BADGE, alone or followed by a comma and a qualifier.
 *
 * @param {{ access?: string, rule?: { badge?: unknown } } | undefined} access
 * @returns {boolean}
 */
export function admitsAnyAccount(access) {
    if (!access || access.access !== 'signed-in') return false;
    if (!access.rule) return true;
    const badge = access.rule.badge;
    return typeof badge === 'string' && (badge === ANY_ACCOUNT_BADGE || badge.startsWith(`${ANY_ACCOUNT_BADGE},`));
}

/**
 * The problems with where an operation a requester may call is documented: one open to a holder
 * of REQUESTER_CAPABILITY, or to any signed-in account, in a unit whose audiences leave out
 * `requester`, which a requester who may call it could not read about.
 *
 * @param {string} key `METHOD /path`.
 * @param {object | undefined} access The operation's access record.
 * @param {string} unit The unit the operation is in.
 * @param {readonly string[] | undefined} audiences The unit's audiences (catalog.ts).
 * @returns {string[]}
 */
export function requesterUnitProblems(key, access, unit, audiences) {
    if (!audiences || audiences.includes('requester')) return [];
    if (admitsRequesters(access)) {
        return [`${key} is open to a holder of ${REQUESTER_CAPABILITY}, but its unit ${unit} is not read by requesters: map it to a unit they read (a "-self" part).`];
    }
    if (admitsAnyAccount(access)) {
        return [`${key} is open to any signed-in account, but its unit ${unit} is not read by requesters: map it to a unit they read (a "-self" part).`];
    }
    return [];
}

/** One operation of the OpenAPI document in the reference's shape; `clean` tidies its texts. */
export function compactOperation(method, path, operation, clean = cleanText) {
    const out = { method, path, category: categoryOf(path) };
    const tag = Array.isArray(operation.tags) && typeof operation.tags[0] === 'string' ? operation.tags[0] : undefined;
    if (tag) out.tag = tag;
    const summary = clean(operation.summary);
    if (summary) out.summary = summary;
    const description = clean(operation.description);
    if (description) out.description = description;
    if (operation.deprecated === true) out.deprecated = true;
    const access = accessOf(operation);
    if (access) out.access = access;

    if (Array.isArray(operation.parameters) && operation.parameters.length > 0) {
        out.parameters = operation.parameters.map((p) => {
            const parameter = { name: p.name, in: p.in };
            if (p.required === true) parameter.required = true;
            const text = clean(p.description);
            if (text) parameter.description = text;
            const schema = compactSchema(p.schema, clean);
            if (schema) parameter.schema = schema;
            if (p.deprecated === true) parameter.deprecated = true;
            return parameter;
        });
    }

    if (operation.requestBody) {
        const body = compactContent(operation.requestBody.content, clean);
        const text = clean(operation.requestBody.description);
        out.requestBody = {
            ...(operation.requestBody.required === true ? { required: true } : {}),
            ...(text ? { description: text } : {}),
            ...body,
        };
    }

    const responses = Object.entries(operation.responses ?? {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([status, response]) => {
            const text = clean(response.description);
            return { status, ...(text ? { description: text } : {}), ...compactContent(response.content, clean) };
        });
    if (responses.length > 0) out.responses = responses;
    return out;
}

/**
 * Whether an operation of the reference declares the shape of a success (2xx) response: a schema
 * (JSON, or a file or text body declared with its content type), or a 204, which has no body.
 */
export function declaresSuccessShape(operation) {
    return (operation.responses ?? []).some((r) => /^2/.test(r.status) && (r.schema || r.status === '204'));
}

/**
 * Assigns each operation to the unit the mapping names for it. An operation is named by its
 * controller (its tag, the controller's name without "Controller") or by `METHOD /path`; it must
 * be named exactly once. A mapping entry that names nothing is a problem too, so the mapping
 * cannot rot.
 *
 * @param {{ key: string, tag?: string }[]} operations
 * @param {Record<string, { controllers?: string[], operations?: string[] }>} units
 * @returns {{ unitOf: Map<string, string>, problems: string[] }}
 */
export function assignUnits(operations, units) {
    const problems = [];
    const unitOf = new Map();
    const usedControllers = new Set();
    const usedOperations = new Set();

    const controllerUnits = new Map();
    const operationUnits = new Map();
    for (const [unit, entry] of Object.entries(units)) {
        for (const name of entry.controllers ?? []) {
            if (controllerUnits.has(name)) problems.push(`The controller ${name} is mapped to ${controllerUnits.get(name)} and to ${unit}.`);
            else controllerUnits.set(name, unit);
        }
        for (const key of entry.operations ?? []) {
            if (operationUnits.has(key)) problems.push(`The operation ${key} is mapped to ${operationUnits.get(key)} and to ${unit}.`);
            else operationUnits.set(key, unit);
        }
    }

    for (const op of operations) {
        const matches = [];
        const controller = op.tag ? `${op.tag}Controller` : undefined;
        if (controller && controllerUnits.has(controller)) { matches.push(controllerUnits.get(controller)); usedControllers.add(controller); }
        if (operationUnits.has(op.key)) { matches.push(operationUnits.get(op.key)); usedOperations.add(op.key); }
        if (matches.length === 0) problems.push(`${op.key} (${controller ?? 'no controller'}) is in no API reference unit: add it to api-reference-units.json.`);
        else if (matches.length > 1) problems.push(`${op.key} (${controller}) is mapped twice, by its controller to ${matches[0]} and by itself to ${matches[1]}: list a controller whose operations go to different units by operation only.`);
        else unitOf.set(op.key, matches[0]);
    }

    for (const name of controllerUnits.keys()) if (!usedControllers.has(name)) problems.push(`api-reference-units.json maps the controller ${name}, which serves no operation in the document.`);
    for (const key of operationUnits.keys()) if (!usedOperations.has(key)) problems.push(`api-reference-units.json maps the operation ${key}, which is not in the document.`);
    return { unitOf, problems };
}

/**
 * British spellings the reference must not show, each with the American spelling to write
 * instead. Whole words only, in any case.
 */
export const BRITISH_SPELLINGS = Object.freeze({
    acknowledgement: 'acknowledgment', acknowledgements: 'acknowledgments',
    analyse: 'analyze', analysed: 'analyzed',
    authorise: 'authorize', authorised: 'authorized', authorises: 'authorizes', authorising: 'authorizing', authorisation: 'authorization',
    behaviour: 'behavior', behaviours: 'behaviors',
    cancelled: 'canceled', cancelling: 'canceling',
    canonicalise: 'canonicalize', canonicalised: 'canonicalized',
    catalogue: 'catalog', centre: 'center', colour: 'color', defence: 'defense',
    enrol: 'enroll', enrolment: 'enrollment', enrolments: 'enrollments',
    favour: 'favor', fulfil: 'fulfill',
    honour: 'honor', honours: 'honors', honoured: 'honored', honouring: 'honoring',
    initialise: 'initialize', initialised: 'initialized',
    labelled: 'labeled', labelling: 'labeling',
    licence: 'license', licences: 'licenses',
    modelled: 'modeled', modelling: 'modeling',
    normalise: 'normalize', normalised: 'normalized',
    organisation: 'organization', organisations: 'organizations', organisational: 'organizational',
    prioritise: 'prioritize', prioritised: 'prioritized',
    recognise: 'recognize', recognised: 'recognized',
    sanitise: 'sanitize', sanitised: 'sanitized',
    serialise: 'serialize', serialised: 'serialized',
    signalled: 'signaled', summarise: 'summarize', synchronise: 'synchronize',
    totalled: 'totaled', utilise: 'utilize',
});

/**
 * The British spellings in a text of the reference, as `[found, american]` pairs. Text between
 * backticks or double quotes is skipped: it is a value, a name or a path quoted as it is (a stored
 * status `Cancelled`, the enum member `KeyCeremonyCancelled`), not the reference's own words.
 *
 * @param {string | undefined} text
 * @returns {[string, string][]}
 */
export function britishSpellingsIn(text) {
    if (typeof text !== 'string') return [];
    const prose = text.replace(/`[^`]*`/g, ' ').replace(/"[^"\n]*"/g, ' ');
    const found = [];
    for (const [word] of prose.matchAll(/[A-Za-z]+/g)) {
        const american = BRITISH_SPELLINGS[word.toLowerCase()];
        if (american) found.push([word, american]);
    }
    return found;
}

/** Every summary and description an operation or a schema shows, with where it is. */
function textsOf(value, where, into) {
    if (Array.isArray(value)) { for (const v of value) textsOf(v, where, into); return into; }
    if (!value || typeof value !== 'object') return into;
    for (const [key, v] of Object.entries(value)) {
        if (key === 'enum') continue;
        if ((key === 'summary' || key === 'description') && typeof v === 'string') into.push([where, v]);
        else textsOf(v, where, into);
    }
    return into;
}

/** One problem per British spelling in the texts of the built units. */
export function spellingProblems(units) {
    const problems = [];
    for (const unit of Object.values(units)) {
        const texts = [];
        for (const op of unit.operations) {
            const where = keyOf(op.method ?? '', op.path ?? '');
            textsOf(op, where, texts);
            for (const text of [op.access?.rule?.badge, op.access?.rule?.text]) if (typeof text === 'string') texts.push([where, text]);
        }
        for (const [name, schema] of Object.entries(unit.schemas)) textsOf(schema, `the schema ${name}`, texts);
        for (const [where, text] of texts) {
            for (const [found, american] of britishSpellingsIn(text)) {
                const problem = `${where} says "${found}": write "${american}" (the reference uses American spelling).`;
                if (!problems.includes(problem)) problems.push(problem);
            }
        }
    }
    return problems;
}

const methodRank = (m) => { const i = METHODS.indexOf(m); return i < 0 ? METHODS.length : i; };
const byPathThenMethod = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : methodRank(a.method) - methodRank(b.method));

/**
 * Builds every unit's reference.
 *
 * @param {object} openapi The OpenAPI 3 document.
 * @param {{ units: Record<string, { controllers?: string[], operations?: string[] }> }} mapping
 * @param {{ operations: { unit: string, method: string, path: string }[] }} manual Operations the
 *        document does not have (served outside a controller), kept by hand.
 * @param {string[]} unitIds The API reference units of the catalog.
 * @param {{ namespaces?: ReadonlySet<string>, audiences?: Record<string, readonly string[]> }} [options]
 *        `namespaces`: those the C# sources declare, so a cref in a summary is named without its
 *        namespace. `audiences`: each unit's audiences (catalog.ts); with them an operation open to
 *        a requester in a unit a requester cannot read fails (requesterUnitProblems).
 * @returns {{ units: Record<string, { operations: object[], schemas: Record<string, object> }>, problems: string[], stats: object }}
 */
export function buildReference(openapi, mapping, manual, unitIds, options = {}) {
    const problems = [];
    const namespaces = options.namespaces ?? new Set();
    const clean = (text) => cleanText(text, namespaces);
    const components = {};
    for (const [name, schema] of Object.entries(openapi?.components?.schemas ?? {})) components[name] = compactSchema(schema, clean);

    const operations = [];
    for (const [path, item] of Object.entries(openapi?.paths ?? {})) {
        for (const [verb, operation] of Object.entries(item)) {
            const method = verb.toUpperCase();
            if (!METHODS.includes(method)) continue;
            const compact = compactOperation(method, path, operation, clean);
            if (!compact.category) problems.push(`${keyOf(method, path)} has no category: add its first path segment to CATEGORY_OF_SEGMENT in build/apiReference.mjs.`);
            if (!compact.access) problems.push(`${keyOf(method, path)} has no access record (x-modularca-access): is AccessRecordFilter still registered?`);
            problems.push(...accessRuleProblems(keyOf(method, path), path, compact.access));
            operations.push({ key: keyOf(method, path), tag: compact.tag, op: compact });
        }
    }

    for (const id of Object.keys(mapping.units ?? {})) if (!unitIds.includes(id)) problems.push(`api-reference-units.json names "${id}", which is not an API reference unit of the catalog.`);
    const { unitOf, problems: mapProblems } = assignUnits(operations, mapping.units ?? {});
    problems.push(...mapProblems);

    const units = Object.fromEntries(unitIds.map((id) => [id, { operations: [], schemas: {} }]));
    for (const { key, op } of operations) {
        const unit = unitOf.get(key);
        if (unit && units[unit]) units[unit].operations.push(op);
        if (unit && options.audiences) problems.push(...requesterUnitProblems(key, op.access, unit, options.audiences[unit]));
    }

    const documented = new Set(operations.map((o) => o.key));
    const manualKeys = new Set();
    for (const entry of manual?.operations ?? []) {
        const { unit, ...op } = entry;
        const key = keyOf(op.method ?? '', op.path ?? '');
        if (!METHODS.includes(op.method)) problems.push(`The hand-kept operation ${key} has no known method.`);
        if (documented.has(key)) problems.push(`The hand-kept operation ${key} is in the OpenAPI document: remove it from api-reference-manual.json.`);
        if (manualKeys.has(key)) problems.push(`The hand-kept operation ${key} is listed twice.`);
        manualKeys.add(key);
        if (!units[unit]) { problems.push(`The hand-kept operation ${key} names the unit "${unit}", which is not an API reference unit.`); continue; }
        if (op.category !== categoryOf(op.path)) problems.push(`The hand-kept operation ${key} has the category "${op.category}"; its path gives "${categoryOf(op.path)}".`);
        if (!op.summary || !op.access) problems.push(`The hand-kept operation ${key} needs a summary and an access record.`);
        units[unit].operations.push(op);
    }

    for (const [id, unit] of Object.entries(units)) {
        if (unit.operations.length === 0) problems.push(`The API reference unit "${id}" has no operation.`);
        unit.operations.sort(byPathThenMethod);
        const refs = new Set();
        collectRefs(unit.operations, components, refs);
        unit.schemas = Object.fromEntries([...refs].sort().map((name) => [name, components[name]]));
    }
    problems.push(...spellingProblems(units));

    const all = Object.values(units).flatMap((u) => u.operations);
    return {
        units,
        problems,
        stats: {
            operations: all.length,
            documented: operations.length,
            manual: manualKeys.size,
            withoutSuccessShape: operations.filter((o) => !declaresSuccessShape(o.op)).length,
        },
    };
}

/**
 * The text of a unit's file: one operation, and one schema, per line, so a change to the API
 * shows as a change to the lines it touches. Key order is the order the objects were built in,
 * which is fixed, so the same document always gives the same bytes.
 */
export function serializeUnit(unit) {
    const operations = unit.operations.map((o) => JSON.stringify(o)).join(',\n');
    const schemas = Object.entries(unit.schemas).map(([name, s]) => `${JSON.stringify(name)}:${JSON.stringify(s)}`).join(',\n');
    return `{"operations":[\n${operations}\n],\n"schemas":{\n${schemas}\n}}\n`;
}
