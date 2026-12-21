/**
 * The shape of the generated API reference (src/data/api-reference/<unit id>.json, written by
 * scripts/generate-api-reference.mjs from the API's OpenAPI document), and the pure helpers the
 * page uses to show and search it. Holds no reference data itself.
 */

/** A schema reduced to what the page shows. `ref` names a schema of the unit's `schemas`. */
export interface ApiSchema {
    ref?: string;
    type?: string;
    format?: string;
    nullable?: boolean;
    enum?: unknown[];
    description?: string;
    items?: ApiSchema;
    properties?: Record<string, ApiSchema>;
    required?: string[];
    additionalProperties?: true | ApiSchema;
    allOf?: ApiSchema[];
    oneOf?: ApiSchema[];
    anyOf?: ApiSchema[];
}

/**
 * Who may call an operation, as the API's authorization attributes say (AccessRecordFilter).
 * `rule` is what an action that checks rights in its own code declares ([AccessRule]): a short
 * `badge` for the card and the rule in a sentence or two (`text`). It comes only with `signed-in`.
 */
export interface ApiAccess {
    access: 'anonymous' | 'signed-in' | 'restricted';
    policies?: { name: string; capability?: string; scope?: 'system' | 'ca' | 'some' }[];
    roles?: string[];
    capabilities?: { capability: string; on: string }[];
    stepUp?: string;
    rule?: { badge: string; text: string };
}

export interface ApiParameter {
    name: string;
    in: 'path' | 'query' | 'header' | 'cookie';
    required?: boolean;
    description?: string;
    schema?: ApiSchema;
    deprecated?: boolean;
}

export interface ApiContent {
    contentTypes?: string[];
    schema?: ApiSchema;
}

export interface ApiResponse extends ApiContent {
    status: string;
    description?: string;
}

export interface ApiOperation {
    method: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    path: string;
    category: string;
    tag?: string;
    summary?: string;
    description?: string;
    deprecated?: boolean;
    access?: ApiAccess;
    parameters?: ApiParameter[];
    requestBody?: ApiContent & { required?: boolean; description?: string };
    responses?: ApiResponse[];
}

/** One content unit of the reference: its operations and the schemas they reach. */
export interface ApiReferenceUnit {
    operations: ApiOperation[];
    schemas: Record<string, ApiSchema>;
}

const METHOD_ORDER = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

/**
 * Several units read together, as one API page or the search shows them: one reference, its
 * operations in path order as the generator orders each unit, so a page's administrator part
 * reads as part of the same list and nothing marks where a part the reader cannot open would be.
 */
export function mergeUnits(units: readonly ApiReferenceUnit[]): ApiReferenceUnit {
    const rank = (m: string) => METHOD_ORDER.indexOf(m);
    return {
        operations: units.flatMap((u) => u.operations)
            .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : rank(a.method) - rank(b.method))),
        schemas: Object.assign({}, ...units.map((u) => u.schemas)) as Record<string, ApiSchema>,
    };
}

/** A schema's name as shown: a namespaced id (`ModularCA.API.X.ParseCsrRequest`) by its last part. */
export function schemaName(ref: string): string {
    const dot = ref.lastIndexOf('.');
    return dot >= 0 ? ref.slice(dot + 1) : ref;
}

/** A short type label for a schema: `string (uuid)`, `CertificateDto[]`, `map of string`. */
export function typeLabel(schema: ApiSchema | undefined): string {
    if (!schema) return 'any';
    if (schema.ref) return schemaName(schema.ref);
    if (schema.allOf?.length === 1) return typeLabel(schema.allOf[0]);
    if (schema.oneOf || schema.anyOf) return (schema.oneOf ?? schema.anyOf ?? []).map(typeLabel).join(' | ');
    let label: string;
    if (schema.type === 'array') label = `${typeLabel(schema.items)}[]`;
    else if (schema.type === 'object' && !schema.properties && schema.additionalProperties) {
        label = `map of ${schema.additionalProperties === true ? 'any' : typeLabel(schema.additionalProperties)}`;
    } else label = schema.type ?? 'object';
    if (schema.format && schema.type !== 'array') label += ` (${schema.format})`;
    return label;
}

/**
 * A path's segments, each starting with its "/" ("/api", "/v1", "/admin/..."), so a card can let the
 * path break before a "/" and nowhere else.
 */
export function pathSegments(path: string): string[] {
    return path.split(/(?=\/)/).filter((s) => s.length > 0);
}

/** The first sentence of a text, without code marks, for the one-line summary on a card's header. */
export function firstSentence(text: string | undefined): string {
    if (!text) return '';
    const paragraph = text.split('\n')[0].replace(/`/g, '');
    const end = paragraph.search(/\.(\s|$)/);
    return end >= 0 ? paragraph.slice(0, end + 1) : paragraph;
}

/** The policies whose holders the console calls by a role's name; the rest are said as a capability and where it is held. */
const POLICY_ROLE_WORDS: Record<string, string> = {
    SystemAdmin: 'System administrator',
};

const POLICY_SCOPE_WORDS: Record<string, string> = { system: 'at system scope', ca: 'on the CA', some: 'at some scope' };

/** Where a capability checked in code is held, by what the check is made against. */
const CAPABILITY_TARGET_WORDS: Record<string, string> = {
    Ca: 'on the CA', CaCertificate: 'on the CA', Certificate: 'on the CA', Csr: 'on the CA',
    SigningProfile: 'on the CA', SshCaKey: 'on the CA', AnyCa: 'on any CA',
};

/**
 * Who may call an operation, in a few words, for the card's header: the declared rule's badge when
 * there is one, otherwise each capability and where it must be held, in the words those badges use.
 */
export function accessLabel(access: ApiAccess | undefined): string | null {
    if (!access) return null;
    if (access.access === 'anonymous') return 'No sign-in';
    if (access.rule) return access.rule.badge;
    if (access.access === 'signed-in') return 'Signed in';
    const held = (capability: string, where: string | undefined) => (where ? `${capability} ${where}` : capability);
    const names = [
        ...(access.policies ?? []).map((p) => POLICY_ROLE_WORDS[p.name]
            ?? (p.capability ? held(p.capability, POLICY_SCOPE_WORDS[p.scope ?? '']) : p.name)),
        ...(access.roles ?? []),
        ...(access.capabilities ?? []).map((c) => held(c.capability, CAPABILITY_TARGET_WORDS[c.on])),
    ];
    return [...new Set(names)].join(' + ');
}

/**
 * Whether an operation declares the shape of a success (2xx) response: a schema (JSON, or a file
 * or text body declared with its content type), or a 204, which has no body.
 */
export function declaresSuccessShape(op: ApiOperation): boolean {
    return (op.responses ?? []).some((r) => r.status.startsWith('2') && (!!r.schema || r.status === '204'));
}

/** The categories of some operations, in a fixed order, so the filter does not reorder as units load. */
export function categoriesOf(operations: readonly ApiOperation[]): string[] {
    return [...new Set(operations.map((o) => o.category))].sort((a, b) => a.localeCompare(b));
}

/** Whether an operation matches a search box's text and a category filter. */
export function matches(op: ApiOperation, query: string, category: string | null): boolean {
    if (category && op.category !== category) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return [op.path, op.method, op.summary ?? '', op.category, op.tag ?? '']
        .some((field) => field.toLowerCase().includes(q));
}
