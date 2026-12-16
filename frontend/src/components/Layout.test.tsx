// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, test, vi } from 'vitest';

const clusterMocks = vi.hoisted(() => ({
    clusterId: '',
    clusters: [] as Array<{ id: string; name: string; role: string; created_at: string }>,
    loading: false,
    ready: true,
    error: null as string | null,
    createCluster: vi.fn(),
    setClusterId: vi.fn(),
    refresh: vi.fn(),
}));

const logoutMock = vi.hoisted(() => vi.fn());
const requestActionMock = vi.hoisted(() =>
    vi.fn((action: () => void | Promise<void>, _description?: string) => {
        void action();
        return true;
    })
);

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => clusterMocks,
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
        logout: logoutMock,
    }),
}));

vi.mock('@/hooks/useUnsavedChanges.tsx', () => ({
    useUnsavedChanges: () => ({
        hasUnsavedChanges: false,
        requestAction: requestActionMock,
        setDirty: vi.fn(),
    }),
}));

vi.mock('@/hooks/useApiLoading.tsx', () => ({
    useApiLoading: () => ({
        pending: 0,
        isLoading: false,
    }),
}));

vi.mock('@/components/AlertBell.tsx', () => ({
    AlertBell: () => <div data-testid='alert-bell' />,
}));

vi.mock('@/components/UpdateNotifier.tsx', () => ({
    UpdateNotifier: () => <div data-testid='update-notifier' />,
}));

vi.mock('@/components/Sidebar.tsx', () => ({
    ClusterPicker: () => <div data-testid='cluster-picker' />,
    Sidebar: ({ headerSlot }: { headerSlot?: React.ReactNode }) => (
        <div data-testid='sidebar'>{headerSlot}</div>
    ),
    navigationFor: () => [],
}));

vi.mock('@/components/PageTransition.tsx', () => ({
    PageTransition: () => <div data-testid='page-transition' />,
}));

vi.mock('@/routes.tsx', () => ({
    preloadAllRoutes: vi.fn(),
    scheduleIdle: () => () => undefined,
}));

vi.mock('@heroui/react', async (importOriginal) => {
    const actual = await importOriginal<typeof import('@heroui/react')>();
    return {
        ...actual,
        useTheme: () => ({ resolvedTheme: 'light', setTheme: vi.fn() }),
    };
});

import { Layout } from './Layout.tsx';

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
    clusterMocks.clusterId = '';
    clusterMocks.clusters = [];
    clusterMocks.ready = true;
    clusterMocks.error = null;
});

function renderLayout(path = '/sites') {
    return render(
        <MemoryRouter initialEntries={[path]}>
            <Routes>
                <Route element={<Layout />} path='*' />
            </Routes>
        </MemoryRouter>
    );
}

describe('Layout', () => {
    test('does not force open a first-cluster creation modal when no clusters exist', () => {
        renderLayout('/sites');
        expect(screen.queryByText('Create your first cluster')).toBeNull();
        expect(screen.queryByRole('heading', { name: 'Create cluster' })).toBeNull();
        expect(screen.getByText('No cluster selected')).toBeTruthy();
        expect(
            screen.getByText(
                'Create a cluster or ask an administrator for access to use cluster features.'
            )
        ).toBeTruthy();
    });

    test('opens a dismissable Create cluster modal only when requested', async () => {
        const user = userEvent.setup();
        clusterMocks.clusterId = 'cluster-default';
        clusterMocks.clusters = [
            {
                id: 'cluster-default',
                name: 'Default',
                role: 'ADMIN',
                created_at: '2026-12-16T00:00:00Z',
            },
        ];

        renderLayout('/');
        expect(screen.queryByRole('heading', { name: 'Create cluster' })).toBeNull();

        await user.click(screen.getAllByRole('button', { name: 'Create cluster' })[0]);
        expect(screen.getByRole('heading', { name: 'Create cluster' })).toBeTruthy();
        expect(screen.getByRole('button', { name: 'Cancel' })).toBeTruthy();
    });

    test('guards logout through unsaved changes confirmation', async () => {
        const user = userEvent.setup();
        renderLayout('/');

        await user.click(screen.getByRole('button', { name: 'Account menu' }));
        await user.click(screen.getByRole('button', { name: 'Log out' }));

        expect(requestActionMock).toHaveBeenCalledTimes(1);
        expect(requestActionMock.mock.calls[0]?.[1]).toContain('logging out');
    });
});
