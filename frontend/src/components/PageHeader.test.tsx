// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';

import { PageHeader } from './PageHeader.tsx';

describe('PageHeader', () => {
    afterEach(() => {
        cleanup();
    });

    test('renders page title without separate cluster context banner', () => {
        render(<PageHeader subtitle='Edge instances' title='Nodes' />);
        expect(screen.getByRole('heading', { name: 'Nodes' })).toBeTruthy();
        expect(screen.getByText('Edge instances')).toBeTruthy();
        expect(screen.queryByText(/Cluster:/)).toBeNull();
    });
});
