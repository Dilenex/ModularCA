import { Link } from 'react-router-dom';
import EndpointCard from './EndpointCard';
import type { Endpoint } from './EndpointCard';

/**
 * One page of the API reference: the endpoints of the parts the account may read, in the order
 * the parts list them. It holds no endpoint data itself; the reader loads the parts (each a
 * gated content file) and passes them in.
 */
export default function ApiCategoryView({ title, endpoints }: { title: string; endpoints: Endpoint[] }) {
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

            <div className="mb-8">
                <h1 className="text-2xl font-semibold text-ink mb-2">{title}</h1>
                <p className="text-ink-muted">
                    {endpoints.length} endpoint{endpoints.length !== 1 ? 's' : ''} in this category.
                </p>
            </div>

            <div className="space-y-2">
                {endpoints.map((ep, idx) => (
                    <EndpointCard key={`${ep.method}-${ep.path}-${idx}`} endpoint={ep} />
                ))}
            </div>
        </div>
    );
}
