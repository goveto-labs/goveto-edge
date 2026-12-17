// @vitest-environment jsdom

import { act, cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, test, vi } from 'vitest';

import Login from './Login.tsx';

const login = vi.hoisted(() => vi.fn());
const methods = vi.hoisted(() => vi.fn());
vi.mock('@/api', () => ({ authApi: { methods }, ApiError: Error }));
vi.mock('@/hooks/useAuth.ts', () => ({ useAuth: () => ({ login }) }));
vi.mock('@/hooks/useCluster.ts', () => ({ useCluster: () => ({ clusters: [] }) }));
vi.mock('@/hooks/useSystemTheme.ts', () => ({ useSystemTheme: () => {} }));

afterEach(cleanup);

test('one Tab or click focuses the next login field even while login options load', async () => {
    const user = userEvent.setup();
    let finish!: () => void;
    methods.mockReturnValue(
        new Promise((resolve) => {
            finish = () =>
                resolve({ local_login_enabled: true, registration_enabled: true, providers: [] });
        })
    );
    render(
        <MemoryRouter>
            <Login />
        </MemoryRouter>
    );
    const email = screen.getByLabelText(/^Email/);
    const password = screen.getByLabelText(/^Password/);
    await user.tab();
    expect(document.activeElement).toBe(email);
    await user.keyboard('user@example.test');
    await user.tab();
    expect(document.activeElement).toBe(password);
    await act(async () => finish());
    expect(document.activeElement).toBe(password);
    await user.keyboard('example');
    await user.tab({ shift: true });
    expect(document.activeElement).toBe(email);
    await user.click(password);
    expect(document.activeElement).toBe(password);
    await user.keyboard('1{Enter}');
    expect(login).toHaveBeenCalledWith({
        email: 'user@example.test',
        password: 'example1',
        code: undefined,
    });
});
