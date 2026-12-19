import React, { useState, useEffect } from 'react';
import { Chevron } from '@shared/components/Chevron';
import { Link, useLocation } from 'react-router-dom';
import { apiLogout } from '../api/client';
import { useTheme } from '@shared/context/ThemeContext';
import { useAuth } from '../context/AuthContext';
import { useScope } from '../context/ScopeContext';
import { PORTAL, PORTAL_LABEL } from '../portal';
import { navItemActive } from '../navActive';
import { scopeLabel } from '../scope';
import LogPanel from './LogPanel';
import TopBar from './TopBar';
import ContinuityNoticeBanner from './ContinuityNoticeBanner';
import { switchBadge } from './BadgeSwitcher';
import { useStepUp } from './StepUpMfaContext';
import { useServerVersion } from '../version';
import { ConsoleSourceNotice } from './ConsoleSourceNotice';
import { useNarrowScreen } from '@shared/hooks/useNarrowScreen';
import type { InstanceModeStatus } from '@shared/generated';
import { apiGet } from '../api/client';
import { SYSTEM_ADMIN } from '../gates';
import { INSTANCE_MODE_CHANGED_EVENT, INSTANCE_MODE_PATH, instanceModeBanner } from '../pages/instanceMode';

import { navSections, showsEventsBar, visibleNavSections } from '../nav';
import { timeZoneNote } from '../timeZoneNote';

const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
    const location = useLocation();
    const { theme, toggleTheme } = useTheme();
    const { user, loading: authLoading } = useAuth();
    const { requireStepUp } = useStepUp();
    const [badgeBusy, setBadgeBusy] = useState(false);
    const { allows, scope, linkScope } = useScope();
    const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
    const [sidebarOpen, setSidebarOpen] = useState(false);
    const narrow = useNarrowScreen();

    // The navigation overlay of a narrow screen closes on Escape, as every other overlay does.
    useEffect(() => {
        if (!sidebarOpen) return;
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setSidebarOpen(false); };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, [sidebarOpen]);

    // The server's version, read after sign-in and kept for the session (the built files carry
    // none). When the server runs another version than this page first read, it was updated under
    // the open page, whose code is the earlier version's: say so until it is reloaded or dismissed.
    const { version: serverVersion, changed: serverChanged, first: firstVersion } = useServerVersion();
    const [driftDismissed, setDriftDismissed] = useState(false);
    const driftKey = firstVersion && serverVersion ? `modca:driftDismissed:${firstVersion.version}:${serverVersion.version}` : null;
    useEffect(() => {
        if (!driftKey) return;
        try { setDriftDismissed(localStorage.getItem(driftKey) === '1'); } catch { /* private mode: show the banner */ }
    }, [driftKey]);

    const showDrift = serverChanged && !driftDismissed;

    // The instance mode: a standing banner whenever it is not full. It cannot be dismissed; it
    // goes when the mode is full again. Read at load, again every minute (the hub can change the
    // mode at any time), and at once when the mode panel changes it.
    const [instanceMode, setInstanceMode] = useState<InstanceModeStatus | null>(null);
    useEffect(() => {
        let cancelled = false;
        const load = () => {
            apiGet<InstanceModeStatus>('/api/v1/admin/instance-mode', { toast: false })
                .then((s) => { if (!cancelled) setInstanceMode(s); })
                .catch(() => { /* an older server, or signed out: no banner */ });
        };
        load();
        const timer = window.setInterval(load, 60_000);
        window.addEventListener(INSTANCE_MODE_CHANGED_EVENT, load);
        return () => {
            cancelled = true;
            window.clearInterval(timer);
            window.removeEventListener(INSTANCE_MODE_CHANGED_EVENT, load);
        };
    }, []);
    const modeBanner = instanceModeBanner(instanceMode);

    const dismissDrift = () => {
        setDriftDismissed(true);
        try {
            if (driftKey) localStorage.setItem(driftKey, '1');
        } catch { /* ignore */ }
    };

    useEffect(() => {
        setSidebarOpen(false);
    }, [location.pathname]);

    const toggleSection = (title: string) => {
        setCollapsed(prev => ({ ...prev, [title]: !prev[title] }));
    };

    // Hide nav items the user cannot reach under the selected scope. While the auth
    // context hydrates we render every link to avoid a content flash; the
    // ProtectedRoute gate and the API remain authoritative.
    const visibleSections = visibleNavSections(navSections, item => !item.gate || authLoading || allows(item.gate));

    const sidebarContent = (
        <nav className="w-56 h-full bg-raised text-ink flex flex-col border-r border-line overflow-y-auto">
            <div className="p-4 border-b border-line flex-shrink-0 flex items-center justify-between">
                <Link to="/dashboard">
                    <h2 className="text-base font-semibold tracking-tight text-ink">ModularCA</h2>
                    <p className="text-xs text-ink-muted">{PORTAL_LABEL}</p>
                </Link>
                <span className="flex items-center gap-0.5">
                {/* The documentation is a separate app under /docs/, so this is a plain link and
                    not a route. It opens beside the console, which is how a guide is read. */}
                <a
                    href="/docs/"
                    target="_blank"
                    rel="noopener"
                    className="p-1.5 rounded hover:bg-hover transition-colors text-ink-muted"
                    title="Documentation (opens in a new tab)"
                    aria-label="Documentation (opens in a new tab)"
                >
                    <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        {/* An open book: two pages meeting at the spine. */}
                        <path d="M12 6.5C10.4 5.2 8.2 4.5 5 4.5H3v14h2c3.2 0 5.4.7 7 2 1.6-1.3 3.8-2 7-2h2v-14h-2c-3.2 0-5.4.7-7 2z" />
                        <path d="M12 6.5v14" />
                    </svg>
                </a>
                <button
                    onClick={toggleTheme}
                    className="p-1.5 rounded hover:bg-hover transition-colors text-ink-muted"
                    title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
                >
                    {theme === 'dark' ? (
                        <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><circle cx="12" cy="12" r="5" strokeWidth="2"/><path strokeWidth="2" d="M12 1v2m0 18v2M4.22 4.22l1.42 1.42m12.72 12.72l1.42 1.42M1 12h2m18 0h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
                    ) : (
                        <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeWidth="2" d="M21 12.79A9 9 0 1111.21 3a7 7 0 009.79 9.79z"/></svg>
                    )}
                </button>
                </span>
            </div>

            <div className="flex-1 py-2 overflow-y-auto">
                {visibleSections.map(section => (
                    <div key={section.title} className="mb-1">
                        <button
                            onClick={() => toggleSection(section.title)}
                            className="w-full px-4 pt-3 pb-1 label-caps hover:text-ink flex justify-between items-center"
                        >
                            {section.title}
                            <span className="text-[10px]"><Chevron open={!(collapsed[section.title])} className="w-3 h-3" /></span>
                        </button>

                        {!collapsed[section.title] && (
                            <ul className="px-2 space-y-0.5">
                                {section.items.map(item => {
                                    const isActive = navItemActive(location.pathname, item.path,
                                        PORTAL === 'user' && item.path !== '/dashboard');
                                    return (
                                        <li key={item.path}>
                                            <Link
                                                to={item.path}
                                                className={`flex items-center gap-2 px-3 py-1.5 max-lg:py-3 rounded text-sm border-l-2 transition-colors ${
                                                    isActive
                                                        ? 'bg-accent-soft text-accent-ink font-medium border-accent'
                                                        : 'text-ink-muted border-transparent hover:bg-hover hover:text-ink'
                                                }`}
                                            >
                                                {item.name}
                                            </Link>
                                        </li>
                                    );
                                })}
                            </ul>
                        )}
                    </div>
                ))}
            </div>

            <div className="p-3 border-t border-line flex-shrink-0 flex items-center gap-2">
                <button
                    onClick={apiLogout}
                    className="flex-1 px-3 py-2 text-sm text-ink-muted hover:text-crit hover:bg-hover rounded transition-colors flex items-center gap-2"
                >
                    {/* Logout glyph: open door frame with an arrow exiting to the right. */}
                    <svg className="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} aria-hidden="true">
                        <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 9V5.25A2.25 2.25 0 0 0 13.5 3h-6a2.25 2.25 0 0 0-2.25 2.25v13.5A2.25 2.25 0 0 0 7.5 21h6a2.25 2.25 0 0 0 2.25-2.25V15m3 0 3-3m0 0-3-3m3 3H9" />
                    </svg>
                    Logout
                </button>
                <Link
                    to="/account"
                    title="My Account"
                    aria-label="My Account"
                    className={`px-3 py-2 rounded transition-colors ${
                        location.pathname === '/account'
                            ? 'bg-accent-soft text-accent-ink'
                            : 'text-ink-muted hover:text-ink hover:bg-hover'
                    }`}
                >
                    {/* Account glyph: head + shoulders, matching the logout icon's size/weight. */}
                    <svg className="w-4 h-4 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} aria-hidden="true">
                        <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 6a3.75 3.75 0 1 1-7.5 0 3.75 3.75 0 0 1 7.5 0ZM4.5 20.118a7.5 7.5 0 0 1 15 0A17.933 17.933 0 0 1 12 21.75c-2.676 0-5.216-.584-7.5-1.632Z" />
                    </svg>
                </Link>
            </div>

        </nav>
    );

    // AGPL section 13 source offer. In the content column rather than the sidebar:
    // sidebarContent is rendered twice (desktop rail and mobile overlay), so a copy
    // there appears twice in the DOM. The legally load-bearing copy is publicui's,
    // which is the surface an unauthenticated remote user can reach — this one is
    // here because operators are remote users too.
    // Pinned under the page on a wide screen. On a phone it wraps to two lines, and pinned it
    // would hold that height on every page; there it is the last thing in the page's own scroll,
    // where it is still on every page. One copy is rendered, in one place or the other.
    // Dates in the console carry no zone; the footer says once which zone they are in. Worked
    // out on every render, so it follows a daylight-saving change.
    const sourceFooter = (
        <footer className={`flex-shrink-0 border-t border-line bg-raised px-4 ${narrow ? 'py-3' : 'py-2'} flex flex-wrap items-baseline gap-x-4 gap-y-1`}>
            <ConsoleSourceNotice server={serverVersion} />
            <span data-time-zone-note className="text-xs text-ink-faint">{timeZoneNote()}</span>
        </footer>
    );

    return (
        <div className="flex h-screen supports-[height:100dvh]:h-dvh bg-ground overflow-hidden">
            {/* Desktop sidebar */}
            <div className="hidden lg:block flex-shrink-0">
                {sidebarContent}
            </div>

            {/* Mobile sidebar overlay */}
            {sidebarOpen && (
                <div className="fixed inset-0 z-40 lg:hidden">
                    <div className="absolute inset-0 bg-scrim" onClick={() => setSidebarOpen(false)} aria-hidden="true" />
                    <div id="mobile-navigation" className="relative w-56 h-full z-50">
                        {sidebarContent}
                    </div>
                </div>
            )}

            <div className="flex-1 flex flex-col overflow-hidden min-w-0">
                <TopBar onOpenSidebar={() => setSidebarOpen(true)} sidebarOpen={sidebarOpen} />
                {/* Instance mode banner: stands for as long as the instance is restricted, in maintenance or in DR mode. */}
                {modeBanner && (
                    <div
                        role="alert"
                        className={`flex items-center justify-between gap-3 px-4 py-1.5 flex-shrink-0 border-b text-xs ${
                            modeBanner.tone === 'crit' ? 'bg-crit-soft border-crit/40 text-crit' : 'bg-warn-soft border-warn/40 text-warn'}`}
                    >
                        <span>
                            <span className="font-semibold">{modeBanner.title}</span>{' '}{modeBanner.text}
                        </span>
                        {PORTAL === 'admin' && allows(SYSTEM_ADMIN) && (
                            <Link to={INSTANCE_MODE_PATH} className="font-semibold underline hover:no-underline flex-shrink-0">
                                Instance mode
                            </Link>
                        )}
                    </div>
                )}
                {/* Rollback notice: the instance found at start that it runs from an earlier or
                    copied state. It cannot be dismissed: it stands until a system administrator
                    acknowledges it with step-up. */}
                {PORTAL === 'admin' && <ContinuityNoticeBanner />}
                {/* The server was updated while this page stayed open. */}
                {showDrift && serverVersion && firstVersion && (
                    <div
                        role="alert"
                        className="flex items-center justify-between gap-3 px-4 py-1.5 flex-shrink-0 bg-warn-soft border-b border-warn/40 text-xs text-warn"
                    >
                        <span>
                            <span className="font-semibold">The server was updated.</span>{' '}
                            This page was loaded under <span className="font-mono">v{firstVersion.version}</span> and the server now runs{' '}
                            <span className="font-mono">v{serverVersion.version}</span>. Reload to load the console that matches it.
                        </span>
                        <div className="flex items-center gap-3 flex-shrink-0">
                            <button
                                onClick={() => window.location.reload()}
                                className="font-semibold underline hover:no-underline"
                            >
                                Reload
                            </button>
                            <button
                                onClick={dismissDrift}
                                aria-label="Dismiss the server-updated warning"
                                className="text-warn opacity-70 hover:opacity-100 transition-opacity"
                            >
                                {'✕'}
                            </button>
                        </div>
                    </div>
                )}

                {/* A link set the scope. Say so, and offer the way back, so following a link
                    never quietly moves someone out of the scope they work in. */}
                {linkScope && (
                    <div
                        role="status"
                        className="flex items-center justify-between gap-3 px-4 py-1.5 flex-shrink-0 bg-info-soft border-b border-info/40 text-xs text-info"
                    >
                        <span>
                            <span className="font-semibold">Scope set by this link:</span> {scopeLabel(scope)}.
                            {' '}Your usual scope is {scopeLabel(linkScope.usual)}; navigating elsewhere returns to it.
                        </span>
                        <span className="flex items-center gap-3 flex-shrink-0">
                            <button onClick={linkScope.leave} className="font-semibold underline hover:no-underline">
                                Back to {scopeLabel(linkScope.usual)}
                            </button>
                            <button onClick={linkScope.keep} className="underline hover:no-underline">
                                Keep {scopeLabel(scope)}
                            </button>
                        </span>
                    </div>
                )}

                {/* Worn-badge banner. Persistent while a badge is worn, absent when badgeless:
                    forgetting which hat you wear is the classic failure of these features. */}
                {user?.badge && (
                    <div
                        role="status"
                        className="flex items-center justify-between gap-3 px-4 py-1.5 flex-shrink-0 bg-badge-worn-soft border-b border-badge-worn/40 text-xs text-badge-worn"
                    >
                        <span>
                            <span className="font-semibold">Wearing badge:</span> {user.badge.name}. This session holds only the rights the badge keeps.
                        </span>
                        <button
                            onClick={async () => { setBadgeBusy(true); try { await switchBadge(null, requireStepUp); } catch { setBadgeBusy(false); } }}
                            disabled={badgeBusy}
                            className="font-semibold underline hover:no-underline disabled:opacity-60 flex-shrink-0"
                        >
                            Take off
                        </button>
                    </div>
                )}


                {/* Explicit landmark + id so a future skip-to-content link
                    can target the main region. Focusable from script, not by Tab: a tour that
                    ends on another page than it began returns focus here. `relative` keeps
                    visually hidden text (`sr-only`, absolutely positioned) inside this scroll
                    region; placed against the page instead, it would make the window scroll. */}
                <main id="content" role="main" tabIndex={-1}
                    className={`relative flex-1 overflow-y-auto bg-ground outline-none ${narrow ? 'flex flex-col' : ''}`}>
                    {children}
                    {/* On a phone the notice ends the page's own scroll. The spacer takes what a
                        short page leaves, so the notice sits at the bottom of the screen and not
                        in the middle of it, under a page that does not fill the screen. */}
                    {narrow && <div className="flex-1 min-h-4" aria-hidden="true" />}
                    {narrow && sourceFooter}
                </main>
                {showsEventsBar(PORTAL, allows) && <LogPanel />}
                {!narrow && sourceFooter}
            </div>
        </div>
    );
};

export default Layout;
