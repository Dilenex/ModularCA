import type { ApiSchema } from './apiReference';
import { schemaName, typeLabel } from './apiReference';

/** How deep named types are opened inside one another before only their names are shown. */
const MAX_DEPTH = 3;

/** The named schemas a schema's fields refer to, directly or as array items or map values. */
function fieldRefs(schema: ApiSchema): string[] {
    const refs: string[] = [];
    const visit = (s: ApiSchema | undefined) => {
        if (!s) return;
        if (s.ref) { refs.push(s.ref); return; }
        visit(s.items);
        if (s.additionalProperties && s.additionalProperties !== true) visit(s.additionalProperties);
        for (const part of [...(s.allOf ?? []), ...(s.oneOf ?? []), ...(s.anyOf ?? [])]) visit(part);
    };
    for (const field of Object.values(schema.properties ?? {})) visit(field);
    visit(schema.items);
    if (schema.additionalProperties && schema.additionalProperties !== true) visit(schema.additionalProperties);
    return [...new Set(refs)];
}

function EnumValues({ values }: { values: unknown[] }) {
    return (
        <p className="text-sm text-ink-muted">
            One of: {values.map((v, i) => (
                <span key={String(v)}>{i > 0 && ', '}<code className="data-mono text-ink">{String(v)}</code></span>
            ))}
        </p>
    );
}

/**
 * A request or response shape: an object's fields as a table, an enum's values, or a type name;
 * the named types its fields use are listed under it, each opened on demand.
 */
export default function SchemaView({ schema, schemas, depth = 0, seen = [] }: {
    schema: ApiSchema;
    schemas: Record<string, ApiSchema>;
    depth?: number;
    seen?: string[];
}) {
    const resolved = schema.ref ? schemas[schema.ref] : schema;
    if (!resolved) return <p className="text-sm text-ink-muted"><code className="data-mono">{typeLabel(schema)}</code></p>;

    const fields = Object.entries(resolved.properties ?? {});
    const required = new Set(resolved.required ?? []);
    const nested = depth < MAX_DEPTH ? fieldRefs(resolved).filter((r) => r !== schema.ref && !seen.includes(r) && schemas[r]) : [];
    const path = schema.ref ? [...seen, schema.ref] : seen;

    return (
        <div className="space-y-2">
            {resolved.description && <p className="text-sm text-ink-muted">{resolved.description}</p>}
            {resolved.enum && <EnumValues values={resolved.enum} />}
            {fields.length > 0 ? (
                <div className="overflow-x-auto">
                    <table className="stack-table w-full text-sm">
                        <thead>
                            <tr className="text-left text-ink-muted border-b border-line">
                                <th className="pb-2 pr-4 font-medium">Field</th>
                                <th className="pb-2 pr-4 font-medium">Type</th>
                                <th className="pb-2 pr-4 font-medium">Required</th>
                                <th className="pb-2 font-medium">Description</th>
                            </tr>
                        </thead>
                        <tbody>
                            {fields.map(([name, field]) => (
                                <tr key={name} className="border-b border-line last:border-0 align-top">
                                    <td className="py-2 pr-4 font-mono text-ink">{name}</td>
                                    <td data-label="Type" className="py-2 pr-4 text-ink-muted">
                                        {typeLabel(field)}{field.nullable ? ', or null' : ''}
                                    </td>
                                    <td data-label="Required" className="py-2 pr-4">
                                        {required.has(name)
                                            ? <span className="text-crit font-medium">Yes</span>
                                            : <span className="text-ink-faint">No</span>}
                                    </td>
                                    <td className="py-2 text-ink-muted">
                                        {field.description}
                                        {field.enum && <> One of: {field.enum.map(String).join(', ')}.</>}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            ) : !resolved.enum && (
                <p className="text-sm text-ink-muted"><code className="data-mono">{typeLabel(schema)}</code></p>
            )}
            {nested.map((ref) => (
                <details key={ref} className="pl-3 border-l border-line">
                    <summary className="cursor-pointer text-sm text-ink hover:text-accent-hover">
                        <code className="data-mono">{schemaName(ref)}</code>
                    </summary>
                    <div className="mt-2">
                        <SchemaView schema={{ ref }} schemas={schemas} depth={depth + 1} seen={path} />
                    </div>
                </details>
            ))}
        </div>
    );
}
