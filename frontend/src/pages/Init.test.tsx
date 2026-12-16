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

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('Init', () => {
    test('opens initialization token help dialog with Docker command and instructions', async () => {
        const user = userEvent.setup();
        render(
            <MemoryRouter>
                <Init />
            </MemoryRouter>
        );

        expect(screen.getByText(/Don't know where to find it\?/i)).toBeTruthy();
        expect(
            screen.queryByRole('heading', { name: 'Where to find the initialization token' })
        ).toBeNull();

        await user.click(screen.getByRole('button', { name: 'Click here' }));

        expect(
            screen.getByRole('heading', { name: 'Where to find the initialization token' })
        ).toBeTruthy();
        expect(screen.getByText('Why is this required?')).toBeTruthy();
        expect(
            screen.getByText(
                'docker compose exec control-api cat /var/lib/goveto-edge/secrets/initialization.token'
            )
        ).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Got it' }));
        expect(
            screen.queryByRole('heading', { name: 'Where to find the initialization token' })
        ).toBeNull();
    });
});
