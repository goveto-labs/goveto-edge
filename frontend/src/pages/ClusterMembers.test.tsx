// @vitest-environment jsdom

import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';

const membersMock = vi.hoisted(() => vi.fn());

vi.mock('@/api', () => ({
    ApiError: class ApiError extends Error {},
    clusterApi: () => ({
        members: membersMock,
        addMemberByEmail: vi.fn(),
        updateMember: vi.fn(),
        removeMember: vi.fn(),
    }),
}));

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: 'cluster-1',
        clusters: [
            {
                id: 'cluster-1',
                name: 'Default',
                role: 'OWNER',
                created_at: '2026-12-16T00:00:00Z',
            },
        ],
        ready: true,
    }),
}));

import ClusterMembers from './ClusterMembers.tsx';

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('ClusterMembers', () => {
    test('renders member name and email without duplicating fallback identifiers', async () => {
        membersMock.mockResolvedValue([
            {
                cluster_id: 'cluster-1',
                user_id: 'user-owner',
                email: 'owner@example.com',
                name: 'Alice Owner',
                status: 'ACTIVE',
                permission: 'OWNER',
                created_at: '2026-12-16T00:00:00Z',
            },
            {
                cluster_id: 'cluster-1',
                user_id: 'user-email-only',
                email: 'only-email@example.com',
                name: '',
                status: 'ACTIVE',
                permission: 'OPERATOR',
                created_at: '2026-12-16T00:00:00Z',
            },
            {
                cluster_id: 'cluster-1',
                user_id: 'user-id-only',
                email: '',
                name: '',
                status: '',
                permission: 'VIEWER',
                created_at: '2026-12-16T00:00:00Z',
            },
        ]);

        render(<ClusterMembers />);

        await waitFor(() => {
            expect(screen.getByText('Alice Owner')).toBeTruthy();
        });
        expect(screen.getByText('owner@example.com')).toBeTruthy();
        expect(screen.getAllByText('only-email@example.com')).toHaveLength(1);
        expect(screen.getAllByText('user-id-only')).toHaveLength(1);
        expect(screen.getByText('3 members')).toBeTruthy();
        expect(screen.getAllByText('Active')).toHaveLength(2);
    });
});
