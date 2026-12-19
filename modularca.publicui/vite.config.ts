import { defineConfig } from 'vite';
import plugin from '@vitejs/plugin-react';
import { resolve } from 'node:path';

const apiTarget = process.env.API_URL || 'https://localhost:5293';

const proxyBase = {
    target: apiTarget,
    changeOrigin: true,
    secure: false,
    headers: {
        'X-Forwarded-Proto': 'https',
    },
};

// No version constants: the public pages do not tell a visitor who has not signed in which build
// runs (the owner's decision). The signed-in consoles carry the version and commit constants.

// Shared code lives above this project root (see ../shared/README.md). The bundler needs
// the alias; the dev server additionally needs fs.allow, because Vite refuses to serve
// files outside the project root unless told to.
const sharedCommon = resolve(process.cwd(), '..', 'shared', 'common', 'src');

export default defineConfig({
    plugins: [plugin()],
    resolve: {
        alias: {
            '@shared': sharedCommon,
            // shared/common sits outside this package, so resolution from a file inside it walks up
            // to the repo root and finds no node_modules. Point React and the router at THIS app's
            // copies. That also guarantees a single React instance in the bundle - two copies break
            // hooks in ways that are painful to diagnose.
            react: resolve(process.cwd(), 'node_modules', 'react'),
            'react-dom': resolve(process.cwd(), 'node_modules', 'react-dom'),
            'react-router-dom': resolve(process.cwd(), 'node_modules', 'react-router-dom'),
        },
    },
    base: '/public/',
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
        port: 53017,
        // Vite refuses to serve files above the project root unless told to; shared/common sits
        // one level up.
        fs: { allow: ['..'] },
        proxy: {
            '/crl': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/crl/, '/api/v1/public/crl'),
            },
            '/ca': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/ca/, '/api/v1/public/ca'),
            },
            '/ocsp': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/ocsp/, '/api/v1/public/ocsp'),
            },
            '/tsa': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/tsa/, '/api/v1/public/tsa'),
            },
            '/est': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/est/, '/api/v1/est'),
            },
            '/scep': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/scep/, '/api/v1/scep'),
            },
            '/.well-known/est': {
                ...proxyBase,
                rewrite: (path: string) => path.replace(/^\/.well-known\/est/, '/api/v1/est'),
            },
        },
    },
});
