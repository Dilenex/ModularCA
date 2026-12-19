import React, { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { PORTAL, OTHER_BASENAME } from '../portal';
import GlobalSearch from './GlobalSearch';
import ScopeSwitcher from './ScopeSwitcher';
import BadgeSwitcher from './BadgeSwitcher';

/**
 * The bar across the top of the content column: the site search in the middle, and on the
 * right the scope, the badge, and the way over to the other portal.
 *
 * Below `lg`, where the sidebar is behind the menu button, the bar is the same set of controls
 * laid out in rows, never a second copy of any of them:
 *
 *  1. the menu button and the wordmark, then a search button and the portal switch;
 *  2. the scope and the badge, sharing the row (left out on the self-service side for an
 *     account with no badges, which would have nothing to choose there);
 *  3. the search box, full width, while the search button holds it open.
 *
 * The scope stays in the bar at every width because pages say "change the scope in the top bar".
 * The sidebar itself keeps the wordmark, the navigation, the theme toggle and sign-out.
 */
const TopBar: React.FC<{ onOpenSidebar: () => void; sidebarOpen?: boolean }> = ({ onOpenSidebar, sidebarOpen = false }) => {
    const { canUseAdminConsole, user } = useAuth();
    const location = useLocation();
    const showPortalSwitch = PORTAL === 'user' ? canUseAdminConsole : true;
    const [searchOpen, setSearchOpen] = useState(false);

    // The second row holds the scope (console only) and the badge. With neither to choose, it
    // would be a row that only says "Default (no badge)": not worth a phone's height.
    const narrowControlsRow = PORTAL === 'admin' || (user?.badges?.length ?? 0) > 0 || !!user?.badge;

    // Opening the search puts the caret in it; following a result, or any navigation, closes it.
    useEffect(() => {
        if (searchOpen) document.getElementById('global-search')?.focus();
    }, [searchOpen]);
    useEffect(() => { setSearchOpen(false); }, [location.pathname, location.search]);

    // Ctrl+K focuses the search (GlobalSearch); on a narrow window the box must be shown first.
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') setSearchOpen(true);
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);

    return (
        <header data-topbar className="flex flex-wrap lg:flex-nowrap items-center gap-x-3 gap-y-2 px-3 sm:px-4 py-2 bg-raised border-b border-line flex-shrink-0">
            {/* Left: sidebar toggle and wordmark on small screens. From lg the sidebar's brand block
                names the console, so the bar does not say it again; the block keeps the search centred. */}
            <div className="flex items-center gap-2 flex-shrink-0 mr-auto lg:mr-0 lg:min-w-[10rem]">
                <button
                    type="button"
                    onClick={onOpenSidebar}
                    aria-label="Open navigation"
                    aria-expanded={sidebarOpen}
                    aria-controls="mobile-navigation"
                    className="lg:hidden p-1.5 rounded-md text-ink-muted hover:bg-hover"
                >
                    <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
                    </svg>
                </button>
                <span className="lg:hidden text-base font-semibold tracking-tight text-ink">ModularCA</span>
            </div>

            {/* Narrow screens: the search is a button that opens the box on a row of its own. */}
            <button
                type="button"
                data-topbar-narrow="search"
                onClick={() => setSearchOpen((o) => !o)}
                aria-label={searchOpen ? 'Close search' : 'Search'}
                aria-expanded={searchOpen}
                aria-controls="topbar-search"
                className={`lg:hidden p-1.5 rounded-md hover:bg-hover ${searchOpen ? 'bg-accent-soft text-accent-ink' : 'text-ink-muted'}`}
            >
                <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth={2} strokeLinecap="round" aria-hidden="true">
                    <circle cx="11" cy="11" r="6.5" />
                    <path d="M16 16l4.5 4.5" />
                </svg>
            </button>

            {/* Middle: the search, centred. Below lg it is the last row, shown while open. */}
            <div
                id="topbar-search"
                className={`${searchOpen ? 'flex' : 'hidden'} lg:flex order-2 lg:order-none basis-full lg:basis-0 lg:flex-1 justify-center min-w-0`}
            >
                <GlobalSearch />
            </div>

            {/* Right: scope, badge, portal switch. Below lg the group dissolves into the bar's
                own rows: the switch stays on the first, scope and badge take the second. */}
            <div className="contents lg:flex lg:items-center lg:gap-3 lg:flex-shrink-0 lg:min-w-0">
                <div
                    data-topbar-narrow="scope-and-badge"
                    className={`${narrowControlsRow ? 'flex' : 'hidden lg:flex'} items-center gap-3 min-w-0 order-1 lg:order-none basis-full lg:basis-auto`}
                >
                    <ScopeSwitcher />
                    <BadgeSwitcher />
                </div>
                {showPortalSwitch && (
                    <a
                        href={`${OTHER_BASENAME}/dashboard`}
                        data-topbar-narrow="portal-switch"
                        title={PORTAL === 'admin' ? 'Open the self-service portal' : 'Open the management console'}
                        className="tap-target px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors whitespace-nowrap"
                    >
                        <span aria-hidden="true" className="mr-1">{'⇄'}</span>
                        {PORTAL === 'admin' ? 'Self-service' : 'Management Console'}
                    </a>
                )}
            </div>
        </header>
    );
};

export default TopBar;
