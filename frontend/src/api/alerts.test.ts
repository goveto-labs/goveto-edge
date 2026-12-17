import { afterEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    get: vi.fn(),
}));

vi.mock('./client.ts', () => ({
    del: vi.fn(),
    get: mocks.get,
    post: vi.fn(),
    put: vi.fn(),
}));

import { alertOverviewApi } from './alerts.ts';

afterEach(() => {
    vi.clearAllMocks();
});

describe('alertOverviewApi', () => {
    it('skips the global loading bar by default while preserving request config', async () => {
        const controller = new AbortController();
        mocks.get.mockResolvedValue({ unread_count: 0, recent: [] });

        await alertOverviewApi.overview({ signal: controller.signal });

        expect(mocks.get).toHaveBeenCalledWith('/alerts/overview', {
            skipGlobalLoading: true,
            signal: controller.signal,
        });
    });
});
