// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';

const apiLoadingMock = vi.hoisted(() => ({
    pending: 0,
    isLoading: false,
}));

vi.mock('@/hooks/useApiLoading.tsx', () => ({
    useApiLoading: () => apiLoadingMock,
}));

import { LoadingSurface, PageLoadingBar } from './LoadingSurface.tsx';

afterEach(() => {
    cleanup();
    apiLoadingMock.pending = 0;
    apiLoadingMock.isLoading = false;
});

describe('LoadingSurface & PageLoadingBar', () => {
    test('PageLoadingBar activates on standard routes when requests are pending', () => {
        apiLoadingMock.pending = 2;
        apiLoadingMock.isLoading = true;

        render(<PageLoadingBar pathname='/sites' />);
        const status = screen.getByRole('status');
        expect(status.className).toContain('bottom-0');
        expect(status.className).toContain('opacity-100');
        expect(screen.getByText('Loading page data…')).toBeTruthy();
    });

    test('PageLoadingBar stays hidden on local-loading detail routes', () => {
        apiLoadingMock.pending = 2;
        apiLoadingMock.isLoading = true;

        render(<PageLoadingBar pathname='/sites/site-1/overview' />);
        expect(screen.queryByRole('status')).toBeNull();
    });

    test('LoadingSurface hides inner progress bar when showProgressBar is false', () => {
        const { container } = render(
            <LoadingSurface isLoading label='Updating page data' showProgressBar={false}>
                <div>Page content</div>
            </LoadingSurface>
        );

        expect(screen.getByRole('status')).toBeTruthy();
        expect(container.querySelector('.local-loading-progress')).toBeNull();
    });
});
