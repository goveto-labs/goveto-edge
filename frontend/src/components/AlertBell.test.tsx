// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useAlertOverview.tsx', () => ({
    useAlertOverview: () => ({
        overview: { firingTotal: 5, clusters: [] },
        loading: false,
        error: null,
        updatedAt: null,
        refresh: vi.fn(),
    }),
}));

import { AlertBell } from './AlertBell.tsx';

afterEach(() => {
    cleanup();
});

describe('AlertBell', () => {
    test('renders firing badge with high-contrast danger foreground text', () => {
        render(
            <MemoryRouter>
                <AlertBell />
            </MemoryRouter>
        );

        const badge = screen.getByText('5');
        expect(badge.classList.contains('bg-danger')).toBe(true);
        expect(badge.classList.contains('text-danger-foreground')).toBe(true);
        expect(badge.classList.contains('text-danger')).toBe(false);
    });
});
