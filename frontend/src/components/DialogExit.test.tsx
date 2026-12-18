// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, test } from 'vitest';

import { DialogShell } from '@/components/DialogShell.tsx';
import { useDialogState } from '@/hooks/useDialogState.ts';

afterEach(cleanup);

function ExitStyles() {
    return (
        <style>
            {'[data-exiting="true"] { animation-name: fade; animation-duration: 100ms; }'}
        </style>
    );
}

function Details({ name }: { name: string | null }) {
    return (
        <>
            <ExitStyles />
            <DialogShell isOpen={!!name} title={name ?? 'Empty'} onOpenChange={() => {}}>
                {name ? 'Details' : 'Loading'}
            </DialogShell>
        </>
    );
}

test('keeps the title and body until HeroUI completes the exit', () => {
    const { rerender } = render(<Details name='Job' />);
    rerender(<Details name={null} />);
    expect(screen.getByText('Job')).toBeTruthy();
    expect(screen.getByText('Details')).toBeTruthy();
    expect(screen.queryByText('Loading')).toBeNull();
    const overlay = document.querySelector('[data-exiting="true"]');
    expect(overlay).toBeTruthy();
    fireEvent.animationEnd(overlay!);
    expect(screen.queryByText('Details')).toBeNull();
});

function Editor() {
    const { value, key, visibility, setValue } = useDialogState<string>();
    return (
        <>
            <ExitStyles />
            <button type='button' onClick={() => setValue('First')}>
                Open first
            </button>
            <button type='button' onClick={() => setValue('Second')}>
                Open second
            </button>
            <output>{value ?? 'released'}</output>
            {value && (
                <DialogShell
                    key={key}
                    {...visibility}
                    title={value}
                    onOpenChange={() => setValue(null)}
                >
                    <input aria-label='Draft' defaultValue={value} />
                </DialogShell>
            )}
        </>
    );
}

test('releases the model on exit and starts a fresh form on interrupted exit', () => {
    render(<Editor />);
    fireEvent.click(screen.getByText('Open first'));
    fireEvent.change(screen.getByLabelText('Draft'), { target: { value: 'edited' } });
    fireEvent.click(screen.getByLabelText('Close dialog'));
    expect(screen.getByDisplayValue('edited')).toBeTruthy();
    fireEvent.click(screen.getByText('Open second'));
    expect(screen.getByDisplayValue('Second')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Close dialog'));
    expect(screen.getByDisplayValue('Second')).toBeTruthy();
    fireEvent.animationEnd(document.querySelector('[data-exiting="true"]')!);
    expect(screen.getByText('released')).toBeTruthy();
    expect(screen.queryByLabelText('Draft')).toBeNull();
});
