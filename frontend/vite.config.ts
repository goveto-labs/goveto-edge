import { TLSSocket } from 'node:tls';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import basicSsl from '@vitejs/plugin-basic-ssl';
import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv, type ProxyOptions } from 'vite';

function apiTarget(mode: string) {
    const { DEV_API_TARGET } = loadEnv(mode, import.meta.dirname, 'DEV_API_');
    const target = new URL(DEV_API_TARGET || 'http://localhost:8080');
    if (!['http:', 'https:'].includes(target.protocol) || target.href !== `${target.origin}/`) {
        throw new Error(
            'DEV_API_TARGET must be an HTTP or HTTPS origin without a path or credentials'
        );
    }

    return target;
}

function apiProxy(target: URL): ProxyOptions {
    return {
        target: target.origin,
        changeOrigin: true,
        cookieDomainRewrite: '',
        ws: true,
        headers: { 'X-Forwarded-Proto': target.protocol.slice(0, -1) },
        bypass(req) {
            // Only translate the dev server's own origin. Never grant another
            // page the upstream origin on HTTP requests or WebSocket upgrades.
            const origin = req.headers.origin;
            if (origin === undefined) return;
            const scheme = req.socket instanceof TLSSocket ? 'https' : 'http';
            const host = req.headers[':authority'] ?? req.headers.host;
            if (!host || origin !== `${scheme}://${host}`) return false;
            req.headers.origin = target.origin;
        },
    };
}

export default defineConfig(({ mode, command, isPreview }) => {
    const target = apiTarget(mode);
    const https = command === 'serve' && !isPreview && target.protocol === 'https:';
    return {
        resolve: {
            alias: {
                '@': fileURLToPath(new URL('./src', import.meta.url)),
            },
        },
        plugins: [react(), tailwindcss(), https && basicSsl()],
        build: {
            rolldownOptions: {
                output: {
                    codeSplitting: {
                        groups: [
                            {
                                name: 'react-vendor',
                                test: /node_modules\/(?:react|react-dom|react-router|react-router-dom)\//,
                            },
                            {
                                name: 'heroui-vendor',
                                test: /node_modules\/(?:@heroui|tailwind-variants)\//,
                            },
                            {
                                name: 'http-vendor',
                                test: /node_modules\/axios\//,
                            },
                        ],
                    },
                },
            },
        },
        server: {
            proxy: {
                '/api': apiProxy(target),
                // A different backend can invalidate the API's session cookies.
                '/health': { target: target.origin, changeOrigin: true },
            },
        },
    };
});
