// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import { DialogShell } from './DialogShell.tsx';

afterEach(() => {
    cleanup();
});

describe('DialogShell', () => {
    test('disables header close button when dialog is not dismissable', async () => {
        const user = userEvent.setup();
        const onOpenChange = vi.fn();

        render(
            <DialogShell
                clusterContext='none'
                isDismissable={false}
                isOpen
                title='Saving changes'
                onOpenChange={onOpenChange}
            >
                <div>Body</div>
            </DialogShell>
        );

        const closeButton = screen.getByRole('button', { name: 'Close dialog' });
        expect((closeButton as HTMLButtonElement).disabled).toBe(true);
        await user.click(closeButton);
        expect(onOpenChange).not.toHaveBeenCalled();
    });
});
