// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/api', () => ({
    ApiError: class ApiError extends Error {},
    initializationApi: {
        initialize: vi.fn(),
    },
}));

vi.mock('@/hooks/useInitialization.tsx', () => ({
    useInitialization: () => ({
        initialized: false,
        complete: vi.fn(),
        refresh: vi.fn(),
    }),
}));

vi.mock('@/hooks/useSystemTheme.ts', () => ({
    useSystemTheme: vi.fn(),
}));

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import Init from './Init.tsx';
import { initializationApi } from '@/api';

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('Init', () => {
    test('submits administrator and gateway details', async () => {
        const user = userEvent.setup();
        render(
            <MemoryRouter>
                <Init />
            </MemoryRouter>
        );

        expect(document.activeElement?.id).toBe('init-name');
        await user.type(screen.getByLabelText(/Administrator name/), 'Admin');
        await user.type(screen.getByLabelText(/Email/), 'admin@example.com');
        await user.type(screen.getByLabelText(/^Password/), 'long-test-password');
        await user.type(screen.getByLabelText(/Confirm password/), 'long-test-password');
        await user.type(
            screen.getByLabelText(/Agent gateway public address/),
            'edge.example.com:8443'
        );
        await user.click(screen.getByRole('button', { name: 'Create administrator and continue' }));

        expect(initializationApi.initialize).toHaveBeenCalledWith({
            name: 'Admin',
            email: 'admin@example.com',
            password: 'long-test-password',
            agent_gateway_public_address: 'edge.example.com:8443',
        });
    });
});
