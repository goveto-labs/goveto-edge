// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, test, vi } from 'vitest';

import { DialogShell } from './DialogShell.tsx';

afterEach(() => {
    cleanup();
});

describe('DialogShell', () => {
    test('disables header close button when dialog is not dismissable and omits cluster banner', async () => {
        const user = userEvent.setup();
        const onOpenChange = vi.fn();

        render(
            <DialogShell
                clusterContext='target'
                isDismissable={false}
                isOpen
                subtitle='Create rule'
                title='Saving changes'
                onOpenChange={onOpenChange}
            >
                <div>Body</div>
            </DialogShell>
        );

        const closeButton = screen.getByRole('button', { name: 'Close dialog' });
        expect((closeButton as HTMLButtonElement).disabled).toBe(true);
        expect(screen.queryByText(/Target cluster:|Cluster:/)).toBeNull();
        await user.click(closeButton);
        expect(onOpenChange).not.toHaveBeenCalled();
    });
});
