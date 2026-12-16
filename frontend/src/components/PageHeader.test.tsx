// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: 'cluster-1',
        clusters: [{ id: 'cluster-1', name: 'Default', role: 'OWNER', created_at: '' }],
    }),
}));

import { PageHeader } from './PageHeader.tsx';

describe('PageHeader', () => {
    afterEach(() => {
        cleanup();
    });

    test('renders active cluster indicator by default', () => {
        render(<PageHeader title='Nodes' />);
        expect(screen.getByText('Cluster: Default')).toBeTruthy();
    });

    test('hides cluster indicator when showCluster is false', () => {
        render(<PageHeader showCluster={false} title='Admin settings' />);
        expect(screen.queryByText('Cluster: Default')).toBeNull();
    });
});
