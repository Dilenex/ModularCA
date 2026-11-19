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

    it('says the one agreed sentence and names no protocol', () => {
        expect(flat(landing)).toContain('> An open source Certificate Authority providing automated certificate management. <');
        for (const word of ['ACME', 'EST', 'SCEP', 'CMP', 'MSAE', 'OCSP', 'Supported Protocols', 'autoenrollment'])
            expect(landing, word).not.toContain(word);
    });

    it('links to CA Certificates and CRL Downloads and nothing else, and reads nothing from the API', () => {
        const paths = [...landing.matchAll(/path: '([^']+)'/g)].map((m) => m[1]);
        expect(paths).toEqual(['/certificates', '/crl']);
        expect(landing).not.toContain('apiGet');
        expect(landing).not.toContain('/api/');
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

    it('still render the source notice', () => {
        expect(read('modularca.publicui/src/components/Layout.tsx')).toContain('<SourceNotice');
    });
});

describe('the public CA Certificates page', () => {
    const page = read('modularca.publicui/src/pages/CaCertificates.tsx');

    it('shows the SHA-256 fingerprint the list carries, grouped as the signed-in Trusted CAs page groups it', () => {
        expect(page).toContain('ca.sha256Fingerprint');
        expect(page).toContain('SHA-256 fingerprint');
        const grouping = "hex.match(/.{2}/g)?.join(':')";
        expect(page).toContain(grouping);
        expect(read('modularca.adminui/src/pages/self/CaInformation.tsx')).toContain(grouping);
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
        expect(page).toContain('eabRequired: boolean;');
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
