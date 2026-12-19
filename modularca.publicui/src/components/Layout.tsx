import React, { useState, useEffect } from 'react';
import { Link, useLocation, Outlet } from 'react-router-dom';
import { useTheme } from '@shared/context/ThemeContext';
import PublicSourceNotice from './PublicSourceNotice';
import { usePublicCas } from '../hooks/usePublicCas';
import { brandInitials, brandLines, ownerName } from '../pages/publicCa';

const navItems = [
    { name: 'Home', path: '/' },
    { name: 'CA Certificates', path: '/certificates' },
    { name: 'CRL Downloads', path: '/crl' },
];

const Layout: React.FC = () => {
    const location = useLocation();
    const { theme, toggleTheme } = useTheme();
    const [menuOpen, setMenuOpen] = useState(false);
    const { cas } = usePublicCas();
    const owner = ownerName(cas);
    const brand = brandLines(owner);

    useEffect(() => {
        setMenuOpen(false);
    }, [location.pathname]);

    return (
        <div className="min-h-screen bg-ground text-ink flex flex-col">
            {/* Header and its phone menu stay at the top while the page scrolls, so the menu
                button is always in reach on a small screen. */}
            <div className="sticky top-0 z-30">
            <header className="bg-raised border-b border-line">
                <div className="max-w-6xl mx-auto px-4 sm:px-6 py-3 sm:py-4 flex items-center justify-between gap-2">
                    <Link to="/" className="flex items-center gap-2 sm:gap-3 min-w-0">
                        <div aria-hidden="true" className="w-8 h-8 shrink-0 bg-accent rounded-lg flex items-center justify-center font-bold text-sm text-on-accent">{brandInitials(owner)}</div>
                        <div className="min-w-0">
                            <p className="text-base sm:text-lg font-bold text-ink leading-none truncate">{brand.title}</p>
                            <p className="text-[10px] text-ink-muted leading-none mt-0.5 truncate">{brand.subtitle}</p>
                        </div>
                    </Link>
                    <div className="flex items-center gap-1 sm:gap-2 shrink-0">
                        <nav className="hidden md:flex gap-1 items-center">
                            {navItems.map((item) => {
                                const active = item.path === '/'
                                    ? location.pathname === '/'
                                    : location.pathname.startsWith(item.path);
                                return (
                                    <Link
                                        key={item.path}
                                        to={item.path}
                                        className={`px-3 py-2 rounded text-sm transition-colors ${
                                            active
                                                ? 'bg-accent-soft text-accent-ink font-medium'
                                                : 'text-ink-muted hover:text-ink hover:bg-hover'
                                        }`}
                                    >
                                        {item.name}
                                    </Link>
                                );
                            })}
                        </nav>
                        <button
                            onClick={toggleTheme}
                            className="sm:ml-2 p-1.5 rounded hover:bg-hover transition-colors text-ink-muted"
                            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
                        >
                            {theme === 'dark' ? (
                                <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><circle cx="12" cy="12" r="5" strokeWidth="2"/><path strokeWidth="2" d="M12 1v2m0 18v2M4.22 4.22l1.42 1.42m12.72 12.72l1.42 1.42M1 12h2m18 0h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
                            ) : (
                                <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeWidth="2" d="M21 12.79A9 9 0 1111.21 3a7 7 0 009.79 9.79z"/></svg>
                            )}
                        </button>
                        <button
                            type="button"
                            onClick={() => setMenuOpen(!menuOpen)}
                            aria-label="Menu"
                            aria-expanded={menuOpen}
                            aria-controls="public-menu"
                            className="md:hidden p-1.5 rounded-md text-ink-muted hover:bg-hover"
                        >
                            <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
                            </svg>
                        </button>
                        {/* Apart from the public pages, at the far right and quieter: the self-service portal
                            is a separate app, so a plain link, not a router Link. */}
                        <a
                            href="/user/"
                            className="tap-target ml-1 sm:ml-2 pl-2 sm:pl-3 border-l border-line py-1.5 text-xs text-ink-muted hover:text-ink hover:underline transition-colors whitespace-nowrap"
                        >
                            Sign in
                        </a>
                    </div>
                </div>
            </header>

            {menuOpen && (
                <div id="public-menu" className="md:hidden border-b border-line bg-raised">
                    <div className="max-w-6xl mx-auto px-4 py-2 flex flex-col space-y-1">
                        {navItems.map((item) => {
                            const active = item.path === '/' ? location.pathname === '/' : location.pathname.startsWith(item.path);
                            return (
                                <Link key={item.path} to={item.path} onClick={() => setMenuOpen(false)}
                                    className={`px-3 py-3 rounded text-sm transition-colors ${active ? 'bg-accent-soft text-accent-ink font-medium' : 'text-ink-muted hover:text-ink hover:bg-hover'}`}>
                                    {item.name}
                                </Link>
                            );
                        })}
                    </div>
                </div>
            )}
            </div>

            {/* Main content */}
            <main className="flex-1">
                <div className="max-w-6xl mx-auto px-4 sm:px-6 py-6 sm:py-8">
                    <Outlet />
                </div>
            </main>

            {/* Footer */}
            <footer className="bg-raised border-t border-line py-6">
                <div className="max-w-6xl mx-auto px-4 sm:px-6 flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
                    <span>Runs on ModularCA, open source certificate authority software</span>
                    {/* AGPL section 13 on the unauthenticated surface. No version or commit here:
                        the signed-in consoles name the exact build. */}
                    <PublicSourceNotice />
                </div>
            </footer>
        </div>
    );
};

export default Layout;
