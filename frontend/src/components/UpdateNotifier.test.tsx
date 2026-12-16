// @vitest-environment jsdom

import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const authState = vi.hoisted(() => ({
    user: {
        id: 'user-1',
        email: 'admin@example.com',
        name: 'Admin',
        role: 'ADMIN' as string,
        status: 'ACTIVE',
    } as {
        id: string;
        email: string;
        name: string;
        role: string;
        status: string;
    } | null,
}));

const updateCheckMock = vi.hoisted(() => vi.fn());

vi.mock('@/hooks/useAuth.ts', () => ({
    useAuth: () => ({
        user: authState.user,
    }),
}));

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

vi.mock('@/api/index.ts', () => ({
    adminSettingsApi: {
        updateCheck: updateCheckMock,
    },
}));

import { SKIPPED_RELEASE_STORAGE_KEY, UpdateNotifier } from './UpdateNotifier.tsx';

describe('UpdateNotifier', () => {
    beforeEach(() => {
        window.localStorage.clear();
        updateCheckMock.mockReset();
        authState.user = {
            id: 'user-1',
            email: 'admin@example.com',
            name: 'Admin',
            role: 'ADMIN',
            status: 'ACTIVE',
        };
    });

    afterEach(() => {
        cleanup();
    });

    test('does not check for updates or render for non-admin users', () => {
        authState.user = {
            id: 'user-2',
            email: 'member@example.com',
            name: 'Member',
            role: 'USER',
            status: 'ACTIVE',
        };

        const { container } = render(<UpdateNotifier />);
        expect(container.firstChild).toBeNull();
        expect(updateCheckMock).not.toHaveBeenCalled();
    });

    test('shows prompt, opens upgrade guide dialog, and allows skipping version', async () => {
        updateCheckMock.mockResolvedValue({
            current_version: 'v0.1.0',
            latest_version: 'v0.2.0',
            update_available: true,
            image: 'ghcr.io/goveto-labs/goveto-edge:v0.2.0',
            release_url: 'https://github.com/goveto-labs/goveto-edge/releases/tag/v0.2.0',
            release_name: 'v0.2.0',
            checked_at: '2026-12-16T10:00:00Z',
        });

        const user = userEvent.setup();
        render(<UpdateNotifier />);

        const trigger = await screen.findByRole('button', {
            name: 'Update available: v0.2.0',
        });
        await user.click(trigger);

        expect(await screen.findByText('Control-plane update available')).toBeTruthy();
        expect(
            screen.getByText(
                'GOVETO_IMAGE_TAG=v0.2.0 docker compose pull control-api && GOVETO_IMAGE_TAG=v0.2.0 docker compose up -d control-api'
            )
        ).toBeTruthy();
        expect(screen.getByText('docker pull ghcr.io/goveto-labs/goveto-edge:v0.2.0')).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Skip this version' }));

        await waitFor(() => {
            expect(window.localStorage.getItem(SKIPPED_RELEASE_STORAGE_KEY)).toBe('v0.2.0');
            expect(screen.queryByRole('button', { name: 'Update available: v0.2.0' })).toBeNull();
        });
    });

    test('shows prompt again when a newer release arrives after skipping an older one', async () => {
        window.localStorage.setItem(SKIPPED_RELEASE_STORAGE_KEY, 'v0.2.0');
        updateCheckMock.mockResolvedValue({
            current_version: 'v0.1.0',
            latest_version: 'v0.3.0',
            update_available: true,
            image: 'ghcr.io/goveto-labs/goveto-edge:v0.3.0',
            checked_at: '2026-12-16T10:00:00Z',
        });

        render(<UpdateNotifier />);

        expect(
            await screen.findByRole('button', { name: 'Update available: v0.3.0' })
        ).toBeTruthy();
    });
});
