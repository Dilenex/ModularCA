import { Link } from 'react-router-dom';
import ApiOperationList from './ApiOperationList';
import type { ApiReferenceUnit } from './apiReference';
import { Notice } from './DocBlocks';

/** The one sentence every API page carries about where the reference comes from and what it lacks. */
export function GeneratedNotice() {
    return (
        <Notice>
            Generated from the API itself. Most endpoints do not yet declare the shape of a successful
            response; where one does not, its card says so.
        </Notice>
    );
}

/**
 * One page of the API reference: the operations of the parts the account may read, with the
 * search box and the category filter. It holds no endpoint data itself; the reader loads the
 * parts (each a gated content file) and passes them in.
 */
export default function ApiCategoryView({ title, reference }: { title: string; reference: ApiReferenceUnit }) {
    return (
        <div className="max-w-4xl mx-auto">
            {/* Breadcrumb */}
            <nav className="flex items-center gap-2 text-sm text-ink-muted mb-6">
                <Link
                    to="/api"
                    className="hover:text-accent-hover transition-colors"
                >
                    API Reference
                </Link>
                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                </svg>
                <span className="text-ink font-medium">{title}</span>
            </nav>

            <div className="mb-6">
                <h1 className="text-2xl font-semibold text-ink mb-2">{title}</h1>
                <p className="text-ink-muted">
                    {reference.operations.length} endpoint{reference.operations.length !== 1 ? 's' : ''} in this category.
                </p>
            </div>

            <div className="mb-6">
                <GeneratedNotice />
            </div>

            <ApiOperationList reference={reference} />
        </div>
    );
}
