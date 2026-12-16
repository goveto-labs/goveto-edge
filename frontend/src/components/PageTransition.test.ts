import { expect, test } from 'vitest';

import { clusterPageKey, isLocalLoadingRoute } from './pageKey.ts';

test('switching clusters creates a new page instance key', () => {
    const clusterA = clusterPageKey('cluster-a', '/sites');
    const clusterB = clusterPageKey('cluster-b', '/sites');

    expect(clusterA).not.toBe(clusterB);
});

test('detail tabs share one page instance within a cluster', () => {
    expect(clusterPageKey('cluster-a', '/sites/site-1/cache')).toBe(
        clusterPageKey('cluster-a', '/sites/site-1/security')
    );
});

test('identifies detail and admin routes that manage local loading states', () => {
    expect(isLocalLoadingRoute('/sites/site-1/overview')).toBe(true);
    expect(isLocalLoadingRoute('/nodes/node-1/overview')).toBe(true);
    expect(isLocalLoadingRoute('/settings/admin/users')).toBe(true);
    expect(isLocalLoadingRoute('/sites')).toBe(false);
    expect(isLocalLoadingRoute('/sites/logs')).toBe(false);
    expect(isLocalLoadingRoute('/sites/create')).toBe(false);
    expect(isLocalLoadingRoute('/nodes/ssh-credentials')).toBe(false);
});
