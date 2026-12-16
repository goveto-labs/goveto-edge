// @vitest-environment jsdom

import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    listClusters: vi.fn(),
    createCluster: vi.fn(),
    selectCluster: vi.fn(),
    cancelPendingReads: vi.fn(),
}));

vi.mock('@/api', () => ({
    cancelPendingReads: mocks.cancelPendingReads,
    clustersApi: {
        list: mocks.listClusters,
        create: mocks.createCluster,
        select: mocks.selectCluster,
    },
}));

vi.mock('@/hooks/useAuth.ts', () => ({
    useAuth: () => ({
        user: {
            id: 'user-1',
            email: 'admin@example.com',
            name: 'Admin',
            role: 'ADMIN',
            status: 'ACTIVE',
        },
        loading: false,
        error: null,
        login: vi.fn(),
        register: vi.fn(),
        logout: vi.fn(),
        refresh: vi.fn(),
    }),
}));

import { ClusterProvider, useCluster } from './useCluster.ts';

function ClusterProbe() {
    const cluster = useCluster();
    return (
        <div>
            <div data-testid='ready'>{String(cluster.ready)}</div>
            <div data-testid='cluster-id'>{cluster.clusterId}</div>
            <div data-testid='cluster-names'>
                {cluster.clusters.map((item) => item.name).join(',')}
            </div>
            <div data-testid='has-requires-cluster'>{String('requiresCluster' in cluster)}</div>
        </div>
    );
}

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('useCluster', () => {
    test('loads and selects the Default cluster automatically', async () => {
        mocks.listClusters.mockResolvedValue({
            clusters: [
                {
                    id: 'cluster-default',
                    name: 'Default',
                    role: 'ADMIN',
                    created_at: '2026-12-16T00:00:00Z',
                },
            ],
            selected_cluster_id: 'cluster-default',
            requires_cluster: false,
        });

        render(
            <ClusterProvider>
                <ClusterProbe />
            </ClusterProvider>
        );

        await waitFor(() => {
            expect(screen.getByTestId('ready').textContent).toBe('true');
        });
        expect(screen.getByTestId('cluster-id').textContent).toBe('cluster-default');
        expect(screen.getByTestId('cluster-names').textContent).toBe('Default');
        expect(screen.getByTestId('has-requires-cluster').textContent).toBe('false');
    });
});
