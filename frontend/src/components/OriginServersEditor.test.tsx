// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, test } from 'vitest';

import {
    createOriginDraft,
    type OriginFormItem,
    OriginServersEditor,
    originDrafts,
    serializeOrigins,
} from './OriginServersEditor.tsx';

function Harness({ initialOrigins }: { initialOrigins: OriginFormItem[] }) {
    const [origins, setOrigins] = useState(initialOrigins);
    return <OriginServersEditor origins={origins} onChange={setOrigins} />;
}

describe('OriginServersEditor', () => {
    afterEach(() => {
        cleanup();
    });

    test('labels origin fields cleanly and hides weight/role controls for a single origin', () => {
        render(<Harness initialOrigins={[createOriginDraft()]} />);

        expect(screen.getByLabelText(/Origin address/i)).toBeTruthy();
        expect(screen.getByLabelText(/Host header/i)).toBeTruthy();
        expect(screen.getByText('Primary · 100% traffic')).toBeTruthy();
        expect(screen.queryByLabelText(/weight/i)).toBeNull();
        expect(screen.queryByText('Routing role')).toBeNull();
    });

    test('loads saved roles and keeps local IDs out of edits and discarded changes', async () => {
        const user = userEvent.setup();
        const saved = [
            {
                protocol: 'HTTPS' as const,
                address: 'primary.example.com:443',
                host_header: 'app.example.com',
                weight: 3,
                priority: 0,
            },
            {
                protocol: 'HTTP' as const,
                address: 'backup.example.com:80',
                host_header: '',
                weight: 1,
                priority: 10,
            },
        ];
        const drafts = originDrafts(saved);
        expect(serializeOrigins(drafts)).toEqual(saved);
        let edited = drafts;
        render(
            <OriginServersEditor
                origins={drafts}
                onChange={(next) => {
                    edited = next;
                }}
            />
        );
        expect(screen.getByDisplayValue('primary.example.com:443')).toBeTruthy();
        expect(screen.getByDisplayValue('app.example.com')).toBeTruthy();
        expect(screen.getByText('Backup · Failover only')).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Primary', pressed: false }));
        expect(serializeOrigins(edited)).toEqual([saved[0], { ...saved[1], priority: 0 }]);
        expect(serializeOrigins(originDrafts(saved))).toEqual(saved);
        expect(saved[1].priority).toBe(10);
    });

    test('shows traffic distribution, weight stepper, and primary/backup failover when multiple origins exist', async () => {
        const user = userEvent.setup();
        render(<Harness initialOrigins={[createOriginDraft()]} />);

        await user.click(screen.getByRole('button', { name: 'Add origin' }));

        expect(screen.getByText('Traffic distribution')).toBeTruthy();
        expect(screen.getAllByText('Primary · 50% traffic')).toHaveLength(2);

        await user.click(screen.getByRole('button', { name: 'Increase origin 1 weight' }));
        expect(screen.getByText('Primary · 67% traffic')).toBeTruthy();
        expect(screen.getByText('Primary · 33% traffic')).toBeTruthy();

        const roleGroups = screen.getAllByRole('group');
        const backupButtons = roleGroups.map((group) =>
            group.querySelector('button:nth-of-type(2)')
        );
        if (!backupButtons[1]) {
            throw new Error('Expected second origin backup button');
        }
        await user.click(backupButtons[1]);

        expect(screen.getByText('Primary · 100% traffic')).toBeTruthy();
        expect(screen.getByText('Backup · Failover only')).toBeTruthy();
    });
});
