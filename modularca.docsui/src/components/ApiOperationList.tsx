import { useMemo, useState } from 'react';
import EndpointCard from './EndpointCard';
import type { ApiReferenceUnit } from './apiReference';
import { categoriesOf, matches } from './apiReference';

const pill = (active: boolean) =>
    `px-3 py-1 text-sm rounded-full border transition-colors cursor-pointer ${
        active ? 'bg-accent text-on-accent border-accent' : 'bg-raised text-ink border-line-strong hover:border-accent'
    }`;

/** The search box and the category filter over some operations, which the caller already holds. */
export function SearchBar({ query, onQuery, categories, category, onCategory }: {
    query: string;
    onQuery: (query: string) => void;
    categories: string[];
    category: string | null;
    onCategory: (category: string | null) => void;
}) {
    return (
        <>
            <div className="mb-4">
                <input
                    type="search"
                    placeholder="Search endpoints by path, summary, or category..."
                    aria-label="Search endpoints"
                    value={query}
                    onChange={(e) => onQuery(e.target.value)}
                    className="w-full px-4 py-2 text-sm bg-raised border border-line-strong rounded-lg text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                />
            </div>
            {categories.length > 1 && (
                <div className="flex flex-wrap gap-2 mb-6">
                    <button type="button" onClick={() => onCategory(null)} className={pill(category === null)}>All</button>
                    {categories.map((c) => (
                        <button key={c} type="button" onClick={() => onCategory(c === category ? null : c)} className={pill(category === c)}>
                            {c}
                        </button>
                    ))}
                </div>
            )}
        </>
    );
}

/** Operations grouped by category, filtered by a search and a category, one card each. */
export function OperationResults({ reference, query, category }: { reference: ApiReferenceUnit; query: string; category: string | null }) {
    const filtered = useMemo(
        () => reference.operations.filter((op) => matches(op, query, category)),
        [reference, query, category]);
    const grouped = useMemo(() => {
        const map = new Map<string, typeof filtered>();
        for (const op of filtered) map.set(op.category, [...(map.get(op.category) ?? []), op]);
        return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
    }, [filtered]);

    return (
        <>
            <p className="text-sm text-ink-muted mb-6">
                Showing {filtered.length} of {reference.operations.length} endpoints
            </p>
            {grouped.length === 0 ? (
                <div className="text-center py-12 text-ink-muted">No endpoints match your search.</div>
            ) : (
                <div className="space-y-8">
                    {grouped.map(([name, ops]) => (
                        <section key={name}>
                            {grouped.length > 1 && <h2 className="text-xl font-semibold text-ink mb-4">{name}</h2>}
                            <div className="space-y-2">
                                {ops.map((op) => (
                                    <EndpointCard key={`${op.method} ${op.path}`} operation={op} schemas={reference.schemas} />
                                ))}
                            </div>
                        </section>
                    ))}
                </div>
            )}
        </>
    );
}

/** A searchable list of the operations of one API page. */
export default function ApiOperationList({ reference }: { reference: ApiReferenceUnit }) {
    const [query, setQuery] = useState('');
    const [category, setCategory] = useState<string | null>(null);
    const categories = useMemo(() => categoriesOf(reference.operations), [reference]);
    return (
        <>
            <SearchBar query={query} onQuery={setQuery} categories={categories} category={category} onCategory={setCategory} />
            <OperationResults reference={reference} query={query} category={category} />
        </>
    );
}
