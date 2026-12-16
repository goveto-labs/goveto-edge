// @vitest-environment jsdom

import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
    logServer: vi.fn(),
    testLogServer: vi.fn(),
    updateLogServer: vi.fn(),
}));

vi.mock('@/api', () => ({
    ApiError: class ApiError extends Error {},
    adminSettingsApi: apiMocks,
}));

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import { AdminLogServer } from './AdminLogServer.tsx';

describe('AdminLogServer', () => {
    beforeEach(() => {
        apiMocks.logServer.mockReset();
        apiMocks.testLogServer.mockReset();
        apiMocks.updateLogServer.mockReset();
    });

    afterEach(() => {
        cleanup();
    });

    test('tests a draft URL without saving', async () => {
        apiMocks.logServer.mockResolvedValue({
            configured: false,
            active: false,
            host: '',
        });
        apiMocks.testLogServer.mockResolvedValue({
            host: 'logs.example.com:5432',
            server_version: '18.1',
            timescaledb_version: '2.19.0',
            latency_ms: 14,
        });

        const user = userEvent.setup();
        render(<AdminLogServer />);

        expect(await screen.findByText('Built-in analytics database')).toBeTruthy();

        const testButton = screen.getByRole('button', { name: 'Test connection' });
        expect((testButton as HTMLButtonElement).disabled).toBe(true);

        await user.type(
            screen.getByLabelText('External TimescaleDB URL'),
            'postgresql://logs:secret@logs.example.com:5432/logs'
        );
        expect((testButton as HTMLButtonElement).disabled).toBe(false);

        await user.click(testButton);

        await waitFor(() => {
            expect(apiMocks.testLogServer).toHaveBeenCalledWith({
                database_secret: 'postgresql://logs:secret@logs.example.com:5432/logs',
            });
        });
        expect(apiMocks.updateLogServer).not.toHaveBeenCalled();
        expect(await screen.findByText('Connection verified')).toBeTruthy();
        expect(screen.getByText(/PostgreSQL 18\.1/)).toBeTruthy();
        expect(screen.getByText(/TimescaleDB 2\.19\.0/)).toBeTruthy();
    });

    test('allows testing the configured external connection with an empty input', async () => {
        apiMocks.logServer.mockResolvedValue({
            configured: true,
            active: true,
            host: 'tsdb.internal:5432',
        });
        apiMocks.testLogServer.mockResolvedValue({
            host: 'tsdb.internal:5432',
            server_version: '18.1',
            timescaledb_version: '2.19.0',
            latency_ms: 6,
        });

        const user = userEvent.setup();
        render(<AdminLogServer />);

        expect(await screen.findByText('External TimescaleDB · tsdb.internal:5432')).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Test connection' }));

        await waitFor(() => {
            expect(apiMocks.testLogServer).toHaveBeenCalledWith({});
        });
        expect(await screen.findByText('Connection verified')).toBeTruthy();
    });
});
