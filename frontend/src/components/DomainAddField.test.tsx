// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import { DomainAddField } from './DomainAddField.tsx';

const originalGetAnimations = Element.prototype.getAnimations;

beforeEach(() => {
    vi.stubGlobal(
        'ResizeObserver',
        class {
            observe() {}
            unobserve() {}
            disconnect() {}
        }
    );
    if (!Element.prototype.getAnimations) {
        Element.prototype.getAnimations = () => [];
    }
});

afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    Element.prototype.getAnimations = originalGetAnimations;
});

describe('DomainAddField', () => {
    test('renders HeroUI Tabs list container and indicator in the Add domains dialog', async () => {
        const user = userEvent.setup();

        render(<DomainAddField addLabel='Add domains' value={[]} onChange={vi.fn()} />);

        await user.click(screen.getByRole('button', { name: 'Add domains' }));

        const container = document.querySelector('[data-slot="tabs-list-container"]');
        expect(container).not.toBeNull();
        expect(container?.className).toContain('tabs__list-container');

        const singleTab = screen.getByRole('tab', { name: 'Single domain' });
        const multipleTab = screen.getByRole('tab', { name: 'Multiple domains' });

        expect(singleTab.getAttribute('aria-selected')).toBe('true');
        expect(singleTab.querySelector('[data-slot="tabs-indicator"]')).not.toBeNull();
        expect(multipleTab.querySelector('[data-slot="tabs-indicator"]')).toBeNull();

        await user.click(multipleTab);

        expect(multipleTab.getAttribute('aria-selected')).toBe('true');
        expect(multipleTab.querySelector('[data-slot="tabs-indicator"]')).not.toBeNull();
        expect(singleTab.querySelector('[data-slot="tabs-indicator"]')).toBeNull();
    });
});
