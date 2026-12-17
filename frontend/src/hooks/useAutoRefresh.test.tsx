// @vitest-environment jsdom

import { act, cleanup, render } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';

import { useAutoRefresh } from './useAutoRefresh.ts';

afterEach(() => {
    cleanup();
    vi.useRealTimers();
});

function Probe({
    refresh,
    onRetry,
}: {
    refresh: (signal: AbortSignal, background: boolean) => Promise<void>;
    onRetry: (retry: () => Promise<void>) => void;
}) {
    const { retry } = useAutoRefresh(refresh, true, 1000);
    onRetry(retry);
    return null;
}

describe('useAutoRefresh', () => {
    test('passes background=false initially/on retry and background=true on interval ticks', async () => {
        vi.useFakeTimers();
        const refresh = vi.fn().mockResolvedValue(undefined);
        let latestRetry: (() => Promise<void>) | null = null;

        render(
            <Probe
                refresh={refresh}
                onRetry={(retry) => {
                    latestRetry = retry;
                }}
            />
        );

        await act(async () => {
            await Promise.resolve();
        });
        expect(refresh).toHaveBeenCalledTimes(1);
        expect(refresh.mock.calls[0]?.[0]).toBeInstanceOf(AbortSignal);
        expect(refresh.mock.calls[0]?.[1]).toBe(false);

        await act(async () => {
            await vi.advanceTimersByTimeAsync(1000);
        });
        expect(refresh).toHaveBeenCalledTimes(2);
        expect(refresh.mock.calls[1]?.[0]).toBeInstanceOf(AbortSignal);
        expect(refresh.mock.calls[1]?.[1]).toBe(true);

        await act(async () => {
            await latestRetry?.();
        });
        expect(refresh).toHaveBeenCalledTimes(3);
        expect(refresh.mock.calls[2]?.[1]).toBe(false);
    });
});
