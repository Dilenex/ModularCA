import type { ReactNode } from 'react';

/**
 * Building blocks for prose pages of the docs site: numbered steps, command blocks, inline
 * notices, and links out of the docs into the console.
 */

/**
 * One step of a procedure. Rendered as a list item, so a page wraps its steps in `StepList`.
 * The number badge is decorative; the heading carries "Step N" for assistive technology.
 */
export function Step({ number, title, id, children }: { number: number; title: string; id?: string; children: ReactNode }) {
    return (
        <li id={id} className="flex gap-4 scroll-mt-4">
            <div aria-hidden="true" className="flex-shrink-0 w-8 h-8 rounded-full bg-accent text-on-accent flex items-center justify-center text-sm font-bold">
                {number}
            </div>
            <div className="flex-1 min-w-0 pt-0.5">
                <h2 className="text-lg font-semibold text-ink mb-2">
                    <span className="sr-only">Step {number}: </span>{title}
                </h2>
                <div className="space-y-3 text-sm text-ink-muted">{children}</div>
            </div>
        </li>
    );
}

/** The ordered list that holds `Step` items. The explicit role keeps list semantics with the markers removed. */
export function StepList({ children }: { children: ReactNode }) {
    return <ol role="list" className="list-none p-0 space-y-10">{children}</ol>;
}

/**
 * A command or file excerpt. The block scrolls sideways when a line is long, so it is focusable
 * and named: a keyboard user can reach it and scroll it with the arrow keys.
 */
export function CodeBlock({ children, label, variant }: { children: ReactNode; label: string; variant?: 'danger' }) {
    const tone = variant === 'danger' ? 'bg-crit-soft border-crit/40 text-crit' : 'bg-sunken border-line text-ink';
    return (
        <pre
            tabIndex={0}
            role="group"
            aria-label={label}
            className={`${tone} border rounded-md px-4 py-3 overflow-x-auto focus:outline-none focus-visible:ring-2 focus-visible:ring-accent`}
        >
            <code className="data-mono">{children}</code>
        </pre>
    );
}

/** A short inline notice. Informational is blue, a warning amber; the label says which, so the color is not the only signal. */
export function Notice({ tone = 'info', children }: { tone?: 'info' | 'warn'; children: ReactNode }) {
    const cls = tone === 'warn' ? 'bg-warn-soft border-warn/40 text-warn' : 'bg-info-soft border-info/40 text-info';
    return (
        <p role="note" className={`${cls} border rounded-md px-4 py-3 text-sm`}>
            <strong className="font-semibold">{tone === 'warn' ? 'Warning: ' : 'Note: '}</strong>
            {children}
        </p>
    );
}

/** Inline code: a file name, a URL shape, a value. */
export function Code({ children }: { children: ReactNode }) {
    return <code className="px-1.5 py-0.5 bg-sunken rounded data-mono text-ink">{children}</code>;
}

/** The name of something on screen (a page, a button, a tab), written as the console labels it. */
export function Ui({ children }: { children: ReactNode }) {
    return <strong className="font-medium text-ink">{children}</strong>;
}

const linkClass = 'text-accent-ink underline hover:no-underline';

/**
 * A link to a console page. The console is served outside the docs site's `/docs` base, so this is
 * a plain anchor and a full navigation, never a router link.
 */
export function ConsoleLink({ to, children }: { to: `/admin${string}` | `/user${string}` | `/mfa-setup`; children: ReactNode }) {
    return <a href={to} className={linkClass}>{children}</a>;
}

/** A link that leaves this instance, such as a file in the source repository. */
export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
    return <a href={href} rel="noopener noreferrer" className={linkClass}>{children}</a>;
}

/** The class docs pages give a router `Link` inside prose, matching `ConsoleLink`. */
export const proseLinkClass = linkClass;
