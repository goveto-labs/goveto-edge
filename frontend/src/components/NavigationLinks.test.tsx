// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, test, vi } from 'vitest';

import { ButtonLink } from './ButtonLink.tsx';
import { GuardedLink } from './GuardedLink.tsx';

const requestAction = vi.hoisted(() => vi.fn());
vi.mock('@/hooks/useUnsavedChanges.tsx', () => ({
    useUnsavedChanges: () => ({ hasUnsavedChanges: true, requestAction }),
}));

function Location() {
    return <output>{useLocation().pathname}</output>;
}

afterEach(() => {
    cleanup();
    requestAction.mockClear();
});

test('a View button exposes a native detail URL and routes normal clicks in the same tab', () => {
    render(
        <MemoryRouter initialEntries={['/sites']}>
            <ButtonLink to='/sites/example/overview' variant='secondary'>
                View
            </ButtonLink>
            <Location />
        </MemoryRouter>
    );
    const link = screen.getByRole('link', { name: 'View' });
    expect(link.getAttribute('href')).toBe('/sites/example/overview');
    expect(screen.queryByRole('button')).toBeNull();
    fireEvent.click(link);
    expect(screen.getByRole('status').textContent).toBe('/sites/example/overview');
});

test('opening another tab leaves edits intact while same-tab navigation requests confirmation', () => {
    render(
        <MemoryRouter initialEntries={['/sites/example/settings/basic']}>
            <GuardedLink to='/sites/example/overview'>Overview</GuardedLink>
            <Location />
        </MemoryRouter>
    );
    const link = screen.getByRole('link', { name: 'Overview' });
    for (const options of [
        { metaKey: true },
        { ctrlKey: true },
        { shiftKey: true },
        { button: 1 },
    ]) {
        // Observe the event after React Router, then suppress jsdom's navigation.
        let intercepted = true;
        document.addEventListener(
            'click',
            (event) => {
                intercepted = event.defaultPrevented;
                event.preventDefault();
            },
            { once: true }
        );
        fireEvent.click(link, options);
        expect(intercepted).toBe(false);
    }
    expect(requestAction).not.toHaveBeenCalled();
    fireEvent.click(link);
    expect(requestAction).toHaveBeenCalledOnce();
    expect(screen.getByRole('status').textContent).toBe('/sites/example/settings/basic');
});
