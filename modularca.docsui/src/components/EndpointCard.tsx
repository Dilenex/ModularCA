import { Fragment, useState } from 'react';
import type { ApiAccess, ApiOperation, ApiSchema } from './apiReference';
import { accessLabel, declaresSuccessShape, firstSentence, pathSegments, typeLabel } from './apiReference';
import SchemaView from './SchemaView';

const methodColors: Record<string, string> = {
    GET: 'bg-ok-soft text-ok',
    HEAD: 'bg-ok-soft text-ok',
    POST: 'bg-info-soft text-accent-ink',
    PUT: 'bg-warn-soft text-warn',
    PATCH: 'bg-warn-soft text-warn',
    DELETE: 'bg-crit-soft text-crit',
};

const SCOPE_TEXT: Record<string, string> = {
    system: 'at system scope',
    ca: 'on the CA the request names, or on any CA when it names none',
    some: 'at some scope; the action decides for its target',
};

/** Text from the API's XML comments: paragraphs, with `code` spans as the generator leaves them. */
function Paragraphs({ text }: { text: string }) {
    return (
        <>
            {text.split('\n\n').map((p, i) => (
                <p key={i} className="text-sm text-ink-muted">
                    {p.split(/`([^`]+)`/).map((part, j) => j % 2 === 1
                        ? <code key={j} className="data-mono text-ink">{part}</code>
                        : part)}
                </p>
            ))}
        </>
    );
}

/**
 * Who may call the operation, in full: the policies and capabilities the API's attributes name,
 * or the rule an action that checks rights in its own code declares.
 */
function AccessDetail({ access, takesStepUpToken }: { access: ApiAccess | undefined; takesStepUpToken: boolean }) {
    if (!access) return null;
    const lines: string[] = [];
    if (access.access === 'anonymous') {
        lines.push('No sign-in required. The endpoint may still check credentials of its own, such as a client certificate, an API key or a protocol\'s authentication.');
    } else if (access.access === 'signed-in' && access.rule) {
        lines.push(access.rule.text);
    } else if (access.access === 'signed-in') {
        lines.push('Any signed-in account.');
    } else {
        for (const p of access.policies ?? []) {
            lines.push(p.capability ? `${p.name}: ${p.capability} ${SCOPE_TEXT[p.scope ?? ''] ?? ''}`.trim() + '.' : `${p.name}.`);
        }
        for (const r of access.roles ?? []) lines.push(`Role ${r}.`);
        for (const c of access.capabilities ?? []) lines.push(`${c.capability} on the CA of the ${c.on} the request names, checked once the body is read.`);
        if ((access.policies?.length ?? 0) + (access.roles?.length ?? 0) + (access.capabilities?.length ?? 0) > 1) {
            lines.push('Each of these must be met.');
        }
    }
    if (access.stepUp) lines.push(`Requires a step-up token (X-MFA-Token) for the operation ${access.stepUp}.`);
    else if (takesStepUpToken) lines.push('Takes a step-up token in X-MFA-Token; the action decides when it is required.');
    return (
        <div>
            <h4 className="text-sm font-semibold text-ink mb-1">Who may call it</h4>
            <ul className="list-disc pl-5 space-y-0.5">
                {lines.map((line) => <li key={line} className="text-sm text-ink-muted">{line}</li>)}
            </ul>
        </div>
    );
}

function Shape({ schema, schemas, contentTypes }: { schema?: ApiSchema; schemas: Record<string, ApiSchema>; contentTypes?: string[] }) {
    return (
        <div className="space-y-2">
            {contentTypes && contentTypes.length > 0 && (
                <p className="text-xs text-ink-faint">{contentTypes.join(', ')}</p>
            )}
            {schema && <SchemaView schema={schema} schemas={schemas} />}
        </div>
    );
}

/**
 * One operation of the API reference, read-only: method, path and summary, and when opened its
 * description, who may call it, its parameters, its request body and its declared responses. The
 * path is always readable whole: the summary gives way to it.
 */
export default function EndpointCard({ operation, schemas }: { operation: ApiOperation; schemas: Record<string, ApiSchema> }) {
    const [expanded, setExpanded] = useState(false);
    const parameters = operation.parameters ?? [];
    const responses = operation.responses ?? [];
    const takesStepUpToken = parameters.some((p) => p.in === 'header' && p.name.toLowerCase() === 'x-mfa-token');
    const access = accessLabel(operation.access);
    const headline = firstSentence(operation.summary);

    const badges = (
        <>
            {operation.deprecated && (
                <span className="inline-flex items-center px-2 py-0.5 text-xs font-medium rounded-full bg-warn-soft text-warn whitespace-nowrap">
                    Deprecated
                </span>
            )}
            {access && (
                <span className="inline-flex items-center px-2 py-0.5 text-xs font-medium rounded-full bg-sunken text-ink-muted whitespace-nowrap">
                    {access}
                </span>
            )}
            <svg
                className={`ml-2 w-4 h-4 shrink-0 text-ink-faint transition-transform ${expanded ? 'rotate-180' : ''}`}
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
            >
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
            </svg>
        </>
    );

    return (
        <div className="bg-raised border border-line rounded-lg overflow-hidden transition-colors hover:border-line-strong">
            {/* The path takes the width it needs and the summary truncates beside it. Where the first
                line cannot hold the method, the path and the badges, the path goes on a line of its own
                under the method, breaking only before a "/". The badges sit at the right of the first
                line; an invisible copy of them at the end of the flow keeps the path and the summary
                from running under them. */}
            <button
                type="button"
                className="relative w-full text-left px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 cursor-pointer"
                onClick={() => setExpanded((prev) => !prev)}
                aria-expanded={expanded}
            >
                <span
                    className={`inline-flex items-center justify-center px-2 py-0.5 text-xs font-bold rounded-full uppercase tracking-wide min-w-[56px] shrink-0 ${methodColors[operation.method] ?? 'bg-sunken text-ink'}`}
                >
                    {operation.method}
                </span>

                <code className={`data-mono text-ink max-w-full ${operation.deprecated ? 'line-through' : ''}`}>
                    {pathSegments(operation.path).map((segment, i) => (
                        <Fragment key={i}>{i > 0 && <wbr />}<span className="whitespace-nowrap">{segment}</span></Fragment>
                    ))}
                </code>

                <span className="hidden sm:block flex-1 basis-0 min-w-0 text-sm text-ink-muted truncate">
                    {headline}
                </span>

                <span aria-hidden="true" className="invisible h-0 ml-auto shrink-0 flex items-center gap-1.5 overflow-hidden">
                    {badges}
                </span>
                <span className="absolute right-4 top-3 h-5 flex items-center gap-1.5">
                    {badges}
                </span>
            </button>

            {/* Summary visible on small screens below the header */}
            <p className="sm:hidden px-4 pb-2 text-sm text-ink-muted">
                {headline}
            </p>

            {expanded && (
                <div className="px-4 pb-4 space-y-4 border-t border-line pt-4">
                    {(operation.summary || operation.description) && (
                        <div className="space-y-2">
                            {operation.summary && <Paragraphs text={operation.summary} />}
                            {operation.description && <Paragraphs text={operation.description} />}
                        </div>
                    )}

                    <AccessDetail access={operation.access} takesStepUpToken={takesStepUpToken} />

                    {parameters.length > 0 && (
                        <div>
                            <h4 className="text-sm font-semibold text-ink mb-2">Parameters</h4>
                            <div className="overflow-x-auto">
                                <table className="stack-table w-full text-sm">
                                    <thead>
                                        <tr className="text-left text-ink-muted border-b border-line">
                                            <th className="pb-2 pr-4 font-medium">Parameter</th>
                                            <th className="pb-2 pr-4 font-medium">In</th>
                                            <th className="pb-2 pr-4 font-medium">Type</th>
                                            <th className="pb-2 pr-4 font-medium">Required</th>
                                            <th className="pb-2 font-medium">Description</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {parameters.map((p) => (
                                            <tr key={`${p.in}-${p.name}`} className="border-b border-line last:border-0 align-top">
                                                <td className="py-2 pr-4 font-mono text-ink">{p.name}</td>
                                                <td data-label="In" className="py-2 pr-4 text-ink-muted">{p.in}</td>
                                                <td data-label="Type" className="py-2 pr-4 text-ink-muted">
                                                    {typeLabel(p.schema)}
                                                    {p.schema?.ref && schemas[p.schema.ref]?.enum && (
                                                        <>: {schemas[p.schema.ref].enum!.map(String).join(', ')}</>
                                                    )}
                                                </td>
                                                <td data-label="Required" className="py-2 pr-4">
                                                    {p.required
                                                        ? <span className="text-crit font-medium">Yes</span>
                                                        : <span className="text-ink-faint">No</span>}
                                                </td>
                                                <td className="py-2 text-ink-muted">{p.description}</td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {operation.requestBody && (
                        <div>
                            <h4 className="text-sm font-semibold text-ink mb-2">
                                Request body{operation.requestBody.required ? '' : ' (optional)'}
                            </h4>
                            {operation.requestBody.description && <Paragraphs text={operation.requestBody.description} />}
                            <Shape schema={operation.requestBody.schema} schemas={schemas} contentTypes={operation.requestBody.contentTypes} />
                        </div>
                    )}

                    <div>
                        <h4 className="text-sm font-semibold text-ink mb-2">Responses</h4>
                        <div className="space-y-3">
                            {responses.map((r) => (
                                <div key={r.status}>
                                    <p className="text-sm text-ink">
                                        <span className="font-mono font-medium">{r.status}</span>
                                        {r.description && <span className="text-ink-muted"> {r.description}</span>}
                                    </p>
                                    {(r.schema || r.contentTypes) && (
                                        <div className="mt-1">
                                            <Shape schema={r.schema} schemas={schemas} contentTypes={r.contentTypes} />
                                        </div>
                                    )}
                                </div>
                            ))}
                        </div>
                        {!declaresSuccessShape(operation) && (
                            <p className="mt-2 text-sm text-ink-faint">The shape of a successful response is not declared.</p>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
}
