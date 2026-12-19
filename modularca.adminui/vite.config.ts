import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';

// No version constants: these built files are served to anyone, signed in or not, so they carry no
// version or commit (the owner's decision, 2026-12-18). The console reads both from /api/v1/version,
// which needs a signed-in caller, once the session exists (src/version.ts).

// Shared code lives above this project root (see ../shared/README.md). The bundler needs
// the alias; the dev server additionally needs fs.allow, because Vite refuses to serve
// files outside the project root unless told to.
const sharedCommon = resolve(process.cwd(), '..', 'shared', 'common', 'src');
// Auth-aware code. Aliased ONLY here — setupui runs before authentication exists and
// docsui/publicui are anonymous, so for them the specifier simply does not resolve. The
// boundary is enforced by wiring, not by convention.
const sharedAuth = resolve(process.cwd(), '..', 'shared', 'authenticated', 'src');

// The production server hands this bundle's index.html to /admin/*, /user/* and the site-root
// sign-in pages; the bundle reads the prefix at load (src/portal.ts). Vite's dev server only
// knows `base`, so mirror that here: those requests are served as if they were the /admin shell.
const SHELL_PREFIXES = ['/user', '/login', '/banner', '/claim', '/mfa-setup', '/mfa-verify', '/mfa-callback'];
function portalShellDev(): Plugin {
  return {
    name: 'modularca-portal-shell',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        const url = req.url ?? '';
        if (SHELL_PREFIXES.some(p => url === p || url.startsWith(p + '/') || url.startsWith(p + '?'))) {
          req.url = '/admin/';
        }
        next();
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), portalShellDev()],
  resolve: {
    alias: {
        '@shared': sharedCommon,
        '@shared-auth': sharedAuth,
        // shared/common sits outside this package, so resolution from a file inside it walks up
        // to the repo root and finds no node_modules. Point React and the router at THIS app's
        // copies. That also guarantees a single React instance in the bundle - two copies break
        // hooks in ways that are painful to diagnose.
        react: resolve(process.cwd(), 'node_modules', 'react'),
        'react-dom': resolve(process.cwd(), 'node_modules', 'react-dom'),
        'react-router-dom': resolve(process.cwd(), 'node_modules', 'react-router-dom'),
        // Same reason as React above: shared/common/src/utils/qrcode.ts imports this,
        // and resolution from a file there finds no node_modules on the way up.
        'qrcode-generator': resolve(process.cwd(), 'node_modules', 'qrcode-generator'),
    },
  },
  base: '/admin/',
  build: {
    // Sourcemaps are built when MODULARCA_SOURCEMAP=1, which the csproj sets for the
    // Staging configuration only. Release stays lean.
    //
    // Worth having: a minified stack like `te.map is not a function` at
    // `index-DbKwh5kT.js:14` cost hours of reverse-engineering bundles by hand to reach a
    // one-line bug. With a sourcemap it is a filename and a line number. The usual argument
    // against shipping them — exposing source — does not apply here: this project is
    // AGPL-3.0 and the source is published. Size is the only real cost, which is why it is
    // off for Release rather than off entirely.
    sourcemap: process.env.MODULARCA_SOURCEMAP === '1',
  },
  server: {
    fs: { allow: ['..'] },
    host: '0.0.0.0',
    port: 3000
  }
});
