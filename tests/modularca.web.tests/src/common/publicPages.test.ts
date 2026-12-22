import { afterEach, describe, expect, it, vi } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * The public pages are shown to anyone, so they say only what a relying party needs: what the
 * product is, the CA certificates and the CRLs. The ACME directory and the list of protocols
 * moved behind sign-in. The pages are not renderable from this React-free project; what is
 * pinned here is their source: the sentence, the links, the routes, and where the console now
 * reads what the anonymous endpoint used to say.
 */
const REPO = resolve(__dirname, '../../../..');
/** A Windows checkout has CRLF; source-reading assertions compare on LF. */
const read = (...parts: string[]) => readFileSync(resolve(REPO, ...parts), 'utf8').replace(/\r\n/g, '\n');
/** JSX text with its line breaks and indentation collapsed, as the browser renders it. */
const flat = (source: string) => source.replace(/\s+/g, ' ');

afterEach(() => vi.unstubAllGlobals());

describe('the public home page', () => {
    const landing = read('modularca.publicui/src/pages/Landing.tsx');

    it('leads with whose CA this is, says what the pages are for, and names no protocol', () => {
        expect(landing).toContain('{owner ?? FALLBACK_HEADING}');
        expect(flat(landing)).toContain('> Get the CA certificate your devices need to trust, and check whether a certificate has been revoked. <');
        expect(landing).not.toContain('An open source Certificate Authority');
        for (const word of ['ACME', 'EST', 'SCEP', 'CMP', 'MSAE', 'OCSP', 'Supported Protocols', 'autoenrollment'])
            expect(landing, word).not.toContain(word);
    });

    it('links to CA Certificates and CRL Downloads and nothing else, and reads only the shared CA list', () => {
        const paths = [...landing.matchAll(/path: '([^']+)'/g)].map((m) => m[1]);
        expect(paths).toEqual(['/certificates', '/crl']);
        expect(landing).toContain('usePublicCas()');
        expect(landing).not.toContain('apiGet');
        expect(landing).not.toContain('/api/');
    });

    it('links each published CA to its entry on CA Certificates', () => {
        expect(landing).toContain('<Link to={caEntryLink(ca)}');
        expect(landing).toContain('{caDisplayName(ca)}');
        expect(landing).not.toContain("names.join(', ')");
    });

    it('makes each card visibly a link: the whole card, an arrow, hover and focus states', () => {
        const card = landing.slice(landing.indexOf('key={card.path}'), landing.indexOf('</Link>', landing.indexOf('key={card.path}')));
        for (const cls of ['group', 'hover:border-accent', 'hover:bg-hover', 'focus-visible:border-accent'])
            expect(card, cls).toContain(cls);
        expect(card).toContain('aria-hidden="true"');
        expect(card).toContain('M5 12h14M13 6l6 6-6 6');
        expect(card).toContain('group-hover:translate-x-1');
    });

    it('draws no stray glyph for an icon', () => {
        expect(landing).not.toMatch(/icon:/);
        expect(landing).not.toMatch(/[\u2300-\u27BF]/);
    });
});

describe('the public pages as a whole', () => {
    it('have no ACME page: no file, no route, no menu entry, no tab title', () => {
        expect(existsSync(resolve(REPO, 'modularca.publicui/src/pages/AcmeDirectory.tsx'))).toBe(false);
        const app = read('modularca.publicui/src/App.tsx');
        const routes = [...app.matchAll(/<Route path="([^"]+)"/g)].map((m) => m[1]);
        expect(routes).toEqual(['/', '/certificates', '/crl', '*']);
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        const menu = [...layout.matchAll(/\{ name: '([^']+)', path: '([^']+)' \}/g)].map((m) => m[2]);
        expect(menu).toEqual(['/', '/certificates', '/crl']);
        expect(read('modularca.publicui/src/components/TitleManager.tsx')).not.toContain('/acme');
    });

    it('read no protocol list from either anonymous endpoint', () => {
        for (const file of ['pages/Landing.tsx', 'pages/CaCertificates.tsx', 'pages/CrlDownload.tsx', 'components/Layout.tsx']) {
            const source = read('modularca.publicui/src', file);
            expect(source, file).not.toContain('enabledProtocols');
            expect(source, file).not.toMatch(/\.protocols\b/);
        }
    });

    it('keep the header, and the phone menu under it, at the top while the page scrolls', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        const sticky = layout.indexOf('<div className="sticky top-0 z-30">');
        expect(sticky).toBeGreaterThan(-1);
        // Both the header and the menu it opens are inside the sticky wrapper, before the content.
        expect(layout.indexOf('<header', sticky)).toBeGreaterThan(sticky);
        expect(layout.indexOf('id="public-menu"', sticky)).toBeGreaterThan(sticky);
        expect(layout.indexOf('id="public-menu"')).toBeLessThan(layout.indexOf('<main'));
    });

    it('still render the source offer, with ModularCA as a product credit in the footer only', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        expect(layout).toContain('<PublicSourceNotice />');
        const header = layout.slice(layout.indexOf('<header'), layout.indexOf('</header>'));
        const footer = layout.slice(layout.indexOf('<footer'), layout.indexOf('</footer>'));
        expect(header).not.toContain('ModularCA');
        expect(footer).toContain('Runs on ModularCA');
    });

    it('have a quiet Sign in link in the header to the self-service portal, at every width, apart at the far right', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        const header = layout.slice(layout.indexOf('<header'), layout.indexOf('</header>'));
        const link = /<a\s+href="\/user\/"\s+className="([^"]+)"\s*>\s*Sign in\s*<\/a>/.exec(header);
        expect(link).not.toBeNull();
        expect(link![1]).toContain('text-ink-muted');
        expect(link![1]).toContain('text-xs');
        expect(link![1]).toContain('border-l');
        expect(link![1]).not.toMatch(/\bhidden\b|bg-accent|text-sm/);
        // After the public navigation, the theme switch and the phone menu button: the last control.
        expect(header.indexOf('href="/user/"')).toBeGreaterThan(header.indexOf('aria-label="Menu"'));
        expect(header.indexOf('<a', header.indexOf('aria-label="Menu"'))).toBe(header.lastIndexOf('<a'));
    });

    it('carry whose CA this is in the header brand, with Certificate Authority as the small line', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        expect(layout).toContain('const brand = brandLines(owner);');
        expect(layout).toContain('{brandInitials(owner)}</div>');
        expect(layout).toContain('leading-none mt-0.5 truncate">{brand.subtitle}</p>');
    });

    it('let the header shrink to a phone: the name truncates and the controls do not shrink', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        expect(layout).toContain('<Link to="/" className="flex items-center gap-2 sm:gap-3 min-w-0">');
        expect(layout).toMatch(/font-bold text-ink leading-none truncate">\{brand\.title\}</);
        expect(layout).toContain('<div className="flex items-center gap-1 sm:gap-2 shrink-0">');
    });

    it('render no version or commit in the footer, and the build gives them none to render', () => {
        const layout = read('modularca.publicui/src/components/Layout.tsx');
        const footer = layout.slice(layout.indexOf('<footer'), layout.indexOf('</footer>'));
        expect(footer).not.toContain('<SourceNotice');
        const notice = read('modularca.publicui/src/components/PublicSourceNotice.tsx');
        for (const said of ['Source code', 'Third-party notices', '{links.license}', '{links.sourceHref}', '{links.noticesHref}'])
            expect(notice, said).toContain(said);
        for (const file of ['components/Layout.tsx', 'components/PublicSourceNotice.tsx', 'components/publicSource.ts', 'vite-env.d.ts']) {
            const source = read('modularca.publicui/src', file);
            expect(source, file).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|__APP_BUILD_TIME__/);
        }
        expect(notice.slice(notice.indexOf('return ('))).not.toMatch(/version|commit|\{v/i);
        expect(read('modularca.publicui/vite.config.ts')).not.toMatch(/__APP_VERSION__|__APP_COMMIT__|rev-parse/);
    });

    it('title each tab with its page heading', () => {
        const manager = read('modularca.publicui/src/components/TitleManager.tsx');
        expect(manager).toContain('document.title = tabTitle(pathname, owner);');
        for (const [file, heading] of [['pages/CaCertificates.tsx', 'CA Certificates'], ['pages/CrlDownload.tsx', 'CRL Downloads']]) {
            const source = read('modularca.publicui/src', file);
            expect(source, file).toMatch(new RegExp(`<h1 [^>]*>${heading}</h1>`));
        }
    });
});

describe('the public CRL Downloads page', () => {
    const page = read('modularca.publicui/src/pages/CrlDownload.tsx');

    it('offers the delta CRL only where the list says a current one exists', () => {
        const at = page.indexOf('/delta');
        expect(at).toBeGreaterThan(-1);
        expect(page.lastIndexOf('{offersDeltaCrl(ca) && (', at)).toBeGreaterThan(page.lastIndexOf('Download full CRL (DER)', at));
        expect(page).toContain('Download delta CRL (DER)');
        // Several CAs on one page: no download is the filled teal button.
        expect(page).not.toContain('bg-accent');
        expect(page).not.toMatch(/>\s*Full CRL\s*</);
    });

    it('shows the CRL number, when it was issued, until when it is valid and how often it is refreshed, in amber when past due', () => {
        for (const said of ['CRL number', 'Issued', 'Valid until', 'ca.crlNumber', 'ca.crlThisUpdate', 'ca.crlNextUpdate', 'refreshText(ca.crlIntervalMinutes)'])
            expect(page, said).toContain(said);
        expect(page).toContain("ca.crlStale ? 'text-warn font-medium' : 'text-ink'");
        expect(page).toContain('text-warn bg-warn-soft border border-warn/40');
        expect(page).not.toContain('Next update due');
        expect(page).not.toContain('Last generated');
        // Public times keep their zone.
        expect(page).toContain("timeZoneName: 'short'");
    });

    it('counts the certificates the current CRL lists, and offers no serial lookup', () => {
        expect(page).toContain('revokedText(ca.crlEntryCount)');
        expect(page).not.toMatch(/<input/);
    });

    it('gives each CA\'s distribution point and OCSP addresses with Copy, and one line under the intro about them', () => {
        expect(page).toContain('<CopyAddress label="CRL distribution point" url={cdp} />');
        expect(page).toContain('<CopyAddress label="OCSP responder" url={ocsp} />');
        expect(page).toContain('{anyAddress');
        expect(page).not.toContain('Revocation checking');
        expect(page.indexOf('{anyAddress')).toBeLessThan(page.indexOf('{cas.map('));
        expect(page).not.toContain('point to these CRL URLs');
    });

    it('names each CA as a link to its entry on CA Certificates, which keeps the subject and serial', () => {
        expect(page).toContain('<Link to={caEntryLink(ca)}');
        expect(page).toContain('{caDisplayName(ca)}');
        expect(page).not.toContain('Subject:');
        expect(page).not.toContain('Serial:');
    });
});

describe('the public CA Certificates page', () => {
    const page = read('modularca.publicui/src/pages/CaCertificates.tsx');

    it('leads with the common name and shows the full subject in the details', () => {
        expect(page).toContain('const friendlyName = caDisplayName(ca);');
        expect(page).not.toContain('{ca.subjectDN || ca.name}');
        expect(page).toContain('Subject:</span> <span className="text-ink">{ca.subjectDN || \'-\'}</span>');
    });

    it('gives the distribution point and OCSP addresses with Copy', () => {
        expect(page).toContain('<CopyAddress label="CRL distribution point" url={cdp} />');
        expect(page).toContain('<CopyAddress label="OCSP responder" url={ocsp} />');
    });

    it('shows the SHA-256 fingerprint the list carries, grouped as the signed-in Trusted CAs page groups it', () => {
        expect(page).toContain('ca.sha256Fingerprint');
        expect(page).toContain('SHA-256 fingerprint');
        const grouping = "hex.match(/.{2}/g)?.join(':')";
        expect(page).toContain(grouping);
        expect(read('modularca.adminui/src/pages/self/CaInformation.tsx')).toContain(grouping);
    });

    it('copies the SHA-256 fingerprint as it copies the addresses', () => {
        expect(page).toContain('<CopyButton text={colonised(fingerprint)} label="SHA-256 fingerprint" />');
        expect(read('modularca.publicui/src/components/CopyAddress.tsx')).toContain('<CopyButton text={url} label={label} />');
    });

    it('offers PEM and DER as two equal outlined buttons, with which file to pick directly under them', () => {
        expect(page).not.toContain('bg-accent');
        expect(page.match(/className=\{OUTLINED\}/g)).toHaveLength(2);
        const der = page.indexOf('Download DER');
        const hint = page.indexOf('Which file:');
        expect(hint).toBeGreaterThan(der);
        expect(page.indexOf('<CopyAddress', der)).toBeGreaterThan(hint);
    });

    it('explains intermediates in the intro only when one is listed, and opens the only CA or the one the address names', () => {
        expect(page).toContain('{listsIntermediate(cas) && \'');
        expect(page).toContain('toggled[id] ?? startsExpanded(ca, cas.length, hash)');
        expect(page).toContain('id={anchor}');
    });

    it('says which file to pick in one short line', () => {
        const hint = flat(page).match(/Which file: [^<]+/)?.[0].trim() ?? '';
        expect(hint).toContain('DER');
        expect(hint).toContain('PEM');
        const words = hint.split(' ').length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });
});

describe('the console after the move', () => {
    it('lists ACME in the self-service navigation, on a route the self-service tree serves', async () => {
        // portal.ts reads the address the bundle was loaded under when it is first imported.
        vi.stubGlobal('window', { location: { pathname: '/user/dashboard', search: '' } });
        const { userNavSections } = await import('@adminui/nav');
        const section = userNavSections.find((s) => s.items.some((i) => i.path === '/acme'));
        expect(section?.title).toBe('CA Information');
        const item = section!.items.find((i) => i.path === '/acme')!;
        expect(item.name).toBe('ACME');
        expect(item.gate).toBeUndefined();

        const app = read('modularca.adminui/src/App.tsx');
        const userRoutes = app.slice(app.indexOf('const UserRoutes'), app.indexOf('const App:'));
        expect(userRoutes).toContain('<Route path="/acme" element={<SelfAcmeDirectory />} />');
        expect(app).toContain("React.lazy(() => import('./pages/self/AcmeDirectory'))");
    });

    it('reads the ACME CAs and their directory URLs from the signed-in endpoint', () => {
        const page = read('modularca.adminui/src/pages/self/AcmeDirectory.tsx');
        expect(page).toContain("'/api/v1/user/acme'");
        expect(page).not.toContain('/api/v1/public/');
        for (const client of ['certbot', 'acme.sh', 'wacs.exe']) expect(page, client).toContain(client);
    });

    it('says when the chosen CA requires external account binding, from the endpoint field, in 20 to 40 words', () => {
        const page = read('modularca.adminui/src/pages/self/AcmeDirectory.tsx');
        expect(read('modularca.adminui/src/pages/self/selfAcme.ts')).toContain('eabRequired: boolean;');
        const start = page.indexOf('{selected.eabRequired && (');
        expect(start).toBeGreaterThan(-1);
        const block = page.slice(start, page.indexOf('/>', start));
        // An informational notice: a requirement to meet, not a fault.
        expect(block).toContain('<InlineNotice');
        expect(block).toContain('severity="info"');
        const title = /title: '([^']+)'/.exec(block)?.[1] ?? '';
        const detail = /detail: '([^']+)'/.exec(block)?.[1] ?? '';
        const words = `${title} ${detail}`.trim().split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        for (const said of ['external account binding', 'EAB key ID', 'HMAC key', 'administrator', 'refuses'])
            expect(`${title} ${detail}`, said).toContain(said);
        // The directory's meta reports the instance-wide setting only, so the page does not read it for this.
        expect(page).not.toContain('externalAccountRequired');
    });

    it('reads the instance-wide protocol switches from a signed-in endpoint, and has no public-portal switch', () => {
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).toContain("'/api/v1/admin/protocol-configs/system-protocols'");
        expect(page).not.toContain('/api/v1/public/info');
        expect(page).not.toContain('isPublicVisible');
        expect(page).not.toContain('Public Portal');
    });
});
