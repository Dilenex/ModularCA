// Content unit "reader": the layout, the navigation and the routes. Its audiences are in
// ../docs/catalog.ts (every signed-in account). It is a gated content file like the pages it
// loads, because the navigation labels are in it; it holds no page text.
import { useEffect, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import { BrowserRouter, Routes, Route, Link, Navigate, useLocation } from 'react-router-dom';
import { ScrollToTop } from '@shared/components/ScrollToTop';
import { useTheme } from '@shared/context/ThemeContext';
import { ToastProvider } from '../context/ToastContext';
import ApiCategoryView, { GeneratedNotice } from '../components/ApiCategoryView';
import { OperationResults, SearchBar } from '../components/ApiOperationList';
import { categoriesOf, mergeUnits, type ApiReferenceUnit } from '../components/apiReference';
import { GuideView, type GuidePart } from '../components/consoleGuide';
import type { DocPageProps } from '../components/pageProps';
import {
    PAGES, navigationFor, pageAt, readableContent,
    type ContentId, type DocPage, type NavSection,
} from '../docs/catalog';

export interface ReaderProps {
    /** The account's documentation audiences, as the server's ticket carries them. */
    audiences: string[];
    /** Resolves once the browser holds a ticket good for a content load; `force` asks for a new one. */
    ensureTicket: (force?: boolean) => Promise<void>;
    /** Called on every navigation, for the shell's session checks. */
    onNavigate: () => void;
    /** Rendered under the page, inside the content column. */
    footer: ReactNode;
}

/**
 * Every content unit but this one, by module path. Vite turns each into its own file under
 * `content/`, named after the module; the server serves a file only to a ticket with one of the
 * audiences the catalog gives it.
 */
const loaders = import.meta.glob(['./*.{ts,tsx}', '!./reader.tsx']) as Record<string, () => Promise<unknown>>;

function loaderOf(id: ContentId): (() => Promise<unknown>) | undefined {
    return loaders[`./${id}.tsx`] ?? loaders[`./${id}.ts`];
}

const loaded = new Map<ContentId, Promise<unknown>>();

/** Loads a content unit once. A failed load is forgotten, so it can be tried again. */
function load(id: ContentId, ensureTicket: ReaderProps['ensureTicket'], force: boolean): Promise<unknown> {
    let unit = loaded.get(id);
    if (!unit || force) {
        const loader = loaderOf(id);
        unit = loader
            ? ensureTicket(force).then(loader)
            : Promise.reject(new Error(`No content unit "${id}".`));
        loaded.set(id, unit);
        unit.catch(() => { if (loaded.get(id) === unit) loaded.delete(id); });
    }
    return unit;
}

const SUFFIX = 'ModularCA Docs';

/** Sets the browser tab title to "<Page> · ModularCA Docs" for a page the account may read. */
function TitleManager({ audiences }: { audiences: string[] }) {
    const { pathname } = useLocation();
    useEffect(() => {
        const page = pageAt(pathname);
        const title = pathname.startsWith('/api') && !page ? 'API Reference'
            : page && readableContent(page, audiences).length > 0 ? page.label
            : null;
        document.title = title ? `${title} · ${SUFFIX}` : SUFFIX;
    }, [pathname, audiences]);
    return null;
}

function Message({ children }: { children: ReactNode }) {
    return <div className="max-w-4xl mx-auto py-12 text-center text-sm text-ink-muted">{children}</div>;
}

/**
 * What a direct link to a page outside the account's audiences shows. It names neither the page
 * nor what it would take to read it.
 */
function NotAvailable() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Not available with your access</h1>
            <p className="text-ink-muted mb-4">
                This page of the documentation is not part of what your account can read. If you need it,
                ask an administrator of this instance.
            </p>
            <Link to="/overview" className="text-accent-ink underline hover:no-underline text-sm">
                Go to the overview
            </Link>
        </div>
    );
}

/** One route: loads the content the account may read of `page` and renders it. */
function PageRoute({ page, audiences, ensureTicket }: { page: DocPage; audiences: string[]; ensureTicket: ReaderProps['ensureTicket'] }) {
    const ids = readableContent(page, audiences);
    const key = ids.join('+');
    const [attempt, setAttempt] = useState(0);
    const [state, setState] = useState<{ key: string; modules: unknown[] | null; failed: boolean }>({ key: '', modules: null, failed: false });

    useEffect(() => {
        if (ids.length === 0) return;
        let cancelled = false;
        setState({ key, modules: null, failed: false });
        Promise.all(ids.map((id) => load(id, ensureTicket, attempt > 0)))
            .then((modules) => { if (!cancelled) setState({ key, modules, failed: false }); })
            .catch(() => { if (!cancelled) setState({ key, modules: null, failed: true }); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [key, attempt]);

    if (ids.length === 0) return <NotAvailable />;

    if (state.key !== key || (!state.modules && !state.failed)) return <Message>Loading...</Message>;

    if (state.failed || !state.modules) {
        return (
            <Message>
                <p className="mb-3">This page could not be loaded.</p>
                <button
                    onClick={() => setAttempt((n) => n + 1)}
                    className="px-3 py-1.5 rounded-md bg-accent text-on-accent hover:bg-accent-hover"
                >
                    Retry
                </button>
            </Message>
        );
    }

    if (page.kind === 'api') {
        const reference = mergeUnits(state.modules.map((m) => (m as { reference: ApiReferenceUnit }).reference));
        return <ApiCategoryView title={page.label} reference={reference} />;
    }

    if (page.kind === 'guide') return <GuideView parts={state.modules as GuidePart[]} />;

    const Page = (state.modules[0] as { default: ComponentType<DocPageProps> }).default;
    return <Page canOpen={(route) => canOpen(route, audiences)} />;
}

/** Whether an account with `audiences` may open the docs page at `route`. */
function canOpen(route: string, audiences: string[]): boolean {
    const page = pageAt(route.split('#')[0]);
    return !!page && readableContent(page, audiences).length > 0;
}

function NavSectionGroup({ section, collapsed, onToggle, onNavigate }: {
    section: NavSection;
    collapsed: boolean;
    onToggle: () => void;
    onNavigate: () => void;
}) {
    const location = useLocation();

    return (
        <div className="mb-1">
            <button
                onClick={onToggle}
                className="w-full flex items-center justify-between px-3 py-2 text-xs font-semibold uppercase tracking-wider text-ink-muted hover:text-ink transition-colors"
            >
                {section.title}
                <svg
                    className={`w-3.5 h-3.5 transition-transform ${collapsed ? '' : 'rotate-90'}`}
                    fill="none" stroke="currentColor" viewBox="0 0 24 24"
                >
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                </svg>
            </button>
            {!collapsed && (
                <ul className="mt-0.5 space-y-0.5">
                    {section.items.map((item) => {
                        const active = location.pathname === item.to;
                        return (
                            <li key={item.to}>
                                <Link
                                    to={item.to}
                                    onClick={onNavigate}
                                    className={`block px-3 py-1.5 max-lg:py-3 pl-6 text-sm rounded-md transition-colors ${
                                        active
                                            ? 'bg-accent-soft text-accent-ink font-medium'
                                            : 'text-ink hover:bg-hover hover:text-ink'
                                    }`}
                                >
                                    {item.label}
                                </Link>
                            </li>
                        );
                    })}
                </ul>
            )}
        </div>
    );
}

/**
 * The API reference's own index: the API pages the account may read, and a search over every
 * endpoint of those pages. The pages' content units are loaded only once the reader searches or
 * picks a category, and only the ones the account's ticket opens.
 */
function ApiIndex({ navigation, audiences, ensureTicket }: { navigation: NavSection[]; audiences: string[]; ensureTicket: ReaderProps['ensureTicket'] }) {
    const section = navigation.find((s) => s.title === 'API Reference');
    const ids = useMemo(() => [...new Set(PAGES
        .filter((p) => p.kind === 'api')
        .flatMap((p) => readableContent(p, audiences)))], [audiences]);
    const [query, setQuery] = useState('');
    const [category, setCategory] = useState<string | null>(null);
    const [attempt, setAttempt] = useState(0);
    const [loaded, setLoaded] = useState<{ key: string; reference: ApiReferenceUnit | null; failed: boolean }>({ key: '', reference: null, failed: false });
    const key = ids.join('+');
    const searching = query.trim() !== '' || category !== null;
    // Loads once the reader first searches, and again for other audiences or a retry.
    const wanted = searching || loaded.key === key;

    useEffect(() => {
        if (!wanted || ids.length === 0) return;
        let cancelled = false;
        setLoaded({ key, reference: null, failed: false });
        Promise.all(ids.map((id) => load(id, ensureTicket, attempt > 0)))
            .then((modules) => {
                if (!cancelled) setLoaded({ key, reference: mergeUnits(modules.map((m) => (m as { reference: ApiReferenceUnit }).reference)), failed: false });
            })
            .catch(() => { if (!cancelled) setLoaded({ key, reference: null, failed: true }); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [wanted, key, attempt]);

    if (!section) return <NotAvailable />;
    const reference = loaded.key === key ? loaded.reference : null;
    const categories = reference ? categoriesOf(reference.operations) : [];
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-6">API Reference</h1>
            <div className="mb-6">
                <GeneratedNotice />
            </div>
            <SearchBar query={query} onQuery={setQuery} categories={categories} category={category} onCategory={setCategory} />
            {searching && (
                reference ? <OperationResults reference={reference} query={query} category={category} />
                    : loaded.key === key && loaded.failed ? (
                        <Message>
                            <p className="mb-3">The endpoints could not be loaded.</p>
                            <button
                                onClick={() => setAttempt((n) => n + 1)}
                                className="px-3 py-1.5 rounded-md bg-accent text-on-accent hover:bg-accent-hover"
                            >
                                Retry
                            </button>
                        </Message>
                    ) : <Message>Loading...</Message>
            )}
            {!searching && <ul className="grid gap-2 sm:grid-cols-2">
                {section.items.map((item) => (
                    <li key={item.to}>
                        <Link
                            to={item.to}
                            className="block px-4 py-3 rounded-lg border border-line bg-raised text-ink hover:border-accent hover:text-accent-hover transition-colors"
                        >
                            {item.label}
                        </Link>
                    </li>
                ))}
            </ul>}
        </div>
    );
}

function ReaderLayout({ audiences, ensureTicket, onNavigate, footer }: ReaderProps) {
    const { theme, toggleTheme } = useTheme();
    const [sidebarOpen, setSidebarOpen] = useState(false);
    const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>({});
    const location = useLocation();

    useEffect(() => {
        onNavigate();
    }, [location.pathname, location.search, onNavigate]);

    const navigation = navigationFor(audiences);

    const toggleSection = (title: string) => {
        setCollapsedSections(prev => ({ ...prev, [title]: !prev[title] }));
    };

    const closeSidebar = () => setSidebarOpen(false);

    const sidebar = (
        <aside className="flex flex-col h-full bg-raised border-r border-line">
            {/* Header */}
            <div className="flex items-center justify-between px-4 py-4 border-b border-line">
                <Link to="/overview" onClick={closeSidebar} className="flex items-center gap-2.5">
                    <div className="w-7 h-7 rounded-md bg-accent flex items-center justify-center">
                        <svg className="w-4 h-4 text-on-accent" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                        </svg>
                    </div>
                    <span className="text-base font-bold text-ink">ModularCA Docs</span>
                </Link>
                <button
                    onClick={toggleTheme}
                    className="p-1.5 rounded-md text-ink-muted hover:bg-hover transition-colors"
                    title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
                >
                    {theme === 'dark' ? (
                        <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
                        </svg>
                    ) : (
                        <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
                        </svg>
                    )}
                </button>
            </div>

            {/* Navigation: only the pages this account may read */}
            <nav className="flex-1 overflow-y-auto py-3 px-2">
                {navigation.map((section) => (
                    <NavSectionGroup
                        key={section.title}
                        section={section}
                        collapsed={!!collapsedSections[section.title]}
                        onToggle={() => toggleSection(section.title)}
                        onNavigate={closeSidebar}
                    />
                ))}
            </nav>
        </aside>
    );

    return (
        <div className="flex h-screen supports-[height:100dvh]:h-dvh overflow-hidden bg-ground">
            {/* Desktop sidebar */}
            <div className="hidden lg:block w-60 flex-shrink-0">
                {sidebar}
            </div>

            {/* Mobile overlay */}
            {sidebarOpen && (
                <div className="fixed inset-0 z-40 lg:hidden">
                    <div className="absolute inset-0 bg-scrim" onClick={closeSidebar} />
                    <div className="relative w-60 h-full z-50">
                        {sidebar}
                    </div>
                </div>
            )}

            {/* Main content */}
            <div className="flex-1 flex flex-col min-w-0">
                {/* Mobile header */}
                <header className="lg:hidden flex items-center gap-3 px-4 py-3 bg-raised border-b border-line">
                    <button
                        type="button"
                        onClick={() => setSidebarOpen(true)}
                        aria-label="Open navigation"
                        aria-expanded={sidebarOpen}
                        className="p-1.5 rounded-md text-ink-muted hover:bg-hover"
                    >
                        <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
                        </svg>
                    </button>
                    <span className="text-base font-bold text-ink">ModularCA Docs</span>
                </header>

                {/* Page content */}
                {/* `relative`: visually hidden text (`sr-only`) is absolutely positioned. Without a
                    positioned ancestor it is placed against the page, far below the window for a
                    long article, and the whole page then scrolls past the footer into nothing. */}
                <main className="relative flex-1 overflow-y-auto p-4 sm:p-6 lg:p-10">
                    <Routes>
                        {PAGES.map((page) => (
                            <Route
                                key={page.route}
                                path={page.route}
                                element={<PageRoute page={page} audiences={audiences} ensureTicket={ensureTicket} />}
                            />
                        ))}

                        <Route path="/api" element={<ApiIndex navigation={navigation} audiences={audiences} ensureTicket={ensureTicket} />} />

                        {/* The Setup Guide was retired in 0.4.6; old links land on the Quick Start. */}
                        <Route path="/setup-guide" element={<Navigate to="/quick-start" replace />} />
                        {/* Renamed in 0.4.0; remove this redirect in 0.5. */}
                        <Route path="/architecture/tenant-model" element={<Navigate to="/architecture/space-model" replace />} />

                        {/* Default redirect */}
                        <Route path="*" element={<Navigate to="/overview" replace />} />
                    </Routes>
                </main>

                {/* The shell's footer (the source offer). Inside the content column, under the
                    page: as a child of the row beside it, it was laid out as a third column and
                    took the page's width. */}
                <footer className="border-t border-line py-2 px-4 sm:px-6 lg:px-10">
                    {footer}
                </footer>
            </div>
        </div>
    );
}

export default function Reader(props: ReaderProps) {
    return (
        <ToastProvider>
            <BrowserRouter basename="/docs">
                <ScrollToTop />
                <TitleManager audiences={props.audiences} />
                <ReaderLayout {...props} />
            </BrowserRouter>
        </ToastProvider>
    );
}
