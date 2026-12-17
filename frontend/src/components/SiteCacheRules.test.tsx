// @vitest-environment jsdom

import type { CachePolicy, CacheRule } from '@/api';

import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import { SiteCacheRules } from './SiteCacheRules.tsx';

const originalGetAnimations = Element.prototype.getAnimations;

beforeEach(() => {
    vi.stubGlobal(
        'ResizeObserver',
        class {
            observe() {}
            unobserve() {}
            disconnect() {}
        }
    );
    if (!Element.prototype.getAnimations) {
        Element.prototype.getAnimations = () => [];
    }
});

afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    Element.prototype.getAnimations = originalGetAnimations;
});

function sampleCache(): CachePolicy {
    return {
        rules: [
            {
                name: 'Static assets',
                ttl: {
                    default_seconds: 3600,
                    override_client_ttl: true,
                    client_seconds: 600,
                    status: { '200': 3600, '404': 60 },
                },
                conditions: {
                    group_operator: 'OR',
                    groups: [
                        {
                            operator: 'AND',
                            rules: [
                                { type: 'PATH_PREFIX', values: ['/assets/'] },
                                { type: 'EXTENSION', values: ['css', 'js'] },
                            ],
                        },
                    ],
                },
            },
        ],
    };
}

function Harness({
    initialCache,
    inheritedRules,
    onCacheChange,
}: {
    initialCache: CachePolicy;
    inheritedRules?: CacheRule[];
    onCacheChange?: (next: CachePolicy) => void;
}) {
    const [cache, setCache] = useState(initialCache);
    return (
        <SiteCacheRules
            cache={cache}
            inheritedRules={inheritedRules}
            isDirty={false}
            saving={false}
            onChange={(next) => {
                setCache(next);
                onCacheChange?.(next);
            }}
            onDiscard={() => undefined}
            onSave={() => undefined}
        />
    );
}

describe('SiteCacheRules', () => {
    test('renders outer rule condition tree, TTL badges, status overrides, and inherited cluster rules', () => {
        render(
            <Harness
                inheritedRules={[
                    {
                        name: 'Cluster default',
                        ttl: { default_seconds: 300, status: {} },
                        conditions: {
                            group_operator: 'OR',
                            groups: [{ operator: 'OR', rules: [{ type: 'ALL' }] }],
                        },
                    },
                ]}
                initialCache={sampleCache()}
            />
        );

        expect(screen.getByText('Static assets')).toBeTruthy();
        expect(screen.getByText('Edge 1 hr')).toBeTruthy();
        expect(screen.getByText('Browser 10 min')).toBeTruthy();
        expect(screen.getByText('/assets/')).toBeTruthy();
        expect(screen.getByText('.css')).toBeTruthy();
        expect(screen.getByText('.js')).toBeTruthy();
        expect(screen.getByText('Status TTL overrides:')).toBeTruthy();
        expect(screen.getByText('Cluster default')).toBeTruthy();
        expect(screen.getByText('All remaining requests')).toBeTruthy();
    });

    test('supports quick starter template creation, duplication, and filtering', async () => {
        const user = userEvent.setup();
        let latest: CachePolicy = { rules: [] };
        render(
            <Harness
                initialCache={{ rules: [] }}
                onCacheChange={(next) => {
                    latest = next;
                }}
            />
        );

        await user.click(screen.getByRole('button', { name: 'Create first rule' }));
        const dialog = screen.getByRole('dialog');
        await user.click(within(dialog).getByRole('button', { name: /Static assets/i }));
        await user.click(within(dialog).getByRole('button', { name: 'Add rule' }));

        expect(latest.rules).toHaveLength(1);
        expect(latest.rules?.[0].name).toBe('Static assets');

        await user.click(screen.getByRole('button', { name: 'Duplicate Static assets' }));
        expect(latest.rules).toHaveLength(2);
        expect(latest.rules?.[1].name).toBe('Static assets (copy)');

        await user.type(screen.getByLabelText('Filter cache rules'), 'non-matching-xyz');
        expect(screen.getByText(/No cache rules match/)).toBeTruthy();
        await user.click(screen.getByRole('button', { name: 'Clear filter' }));
        expect(screen.getByText('Static assets (copy)')).toBeTruthy();
    });

    test('renders and edits per-rule key template and behavior overrides without stored key format', async () => {
        const user = userEvent.setup();
        let latest: CachePolicy = { rules: [] };
        render(
            <Harness
                initialCache={{
                    rules: [
                        {
                            name: 'API cache',
                            ttl: { default_seconds: 120, status: {} },
                            conditions: {
                                group_operator: 'OR',
                                groups: [
                                    {
                                        operator: 'OR',
                                        rules: [{ type: 'PATH_PREFIX', values: ['/api/'] }],
                                    },
                                ],
                            },
                            cache_key: {
                                parts: ['METHOD', 'HOST', 'PATH', 'QUERY'],
                                headers: ['Accept-Language'],
                                cookies: ['region'],
                                query: { normalize: true, exclude: ['utm_*'] },
                            },
                            methods: ['GET', 'POST'],
                            bypass_cache_control: ['s-maxage=0'],
                            request_coalescing: false,
                            cache_range_requests: false,
                            stale: {
                                enabled: true,
                                if_error_seconds: 600,
                                while_revalidate_seconds: 10,
                            },
                        },
                    ],
                }}
                onCacheChange={(next) => {
                    latest = next;
                }}
            />
        );

        expect(screen.getByText('Custom key')).toBeTruthy();
        expect(screen.getByText('Methods: GET, POST')).toBeTruthy();
        expect(screen.getByText('Bypass: s-maxage=0')).toBeTruthy();
        expect(screen.getByText('Coalescing: off')).toBeTruthy();
        expect(screen.getByText('Range: off')).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Edit API cache' }));
        const dialog = screen.getByRole('dialog');
        expect(within(dialog).queryByText('Stored key format')).toBeNull();
        expect(within(dialog).getByText('Key template')).toBeTruthy();
        expect(within(dialog).getByText('Rule cache behavior')).toBeTruthy();

        await user.click(within(dialog).getByRole('button', { name: 'OPTIONS' }));
        await user.click(within(dialog).getByRole('button', { name: 'Save rule' }));
        expect(latest.rules?.[0].methods).toEqual(['GET', 'OPTIONS', 'POST']);
    });
});
