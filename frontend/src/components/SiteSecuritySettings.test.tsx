// @vitest-environment jsdom

import type { SecurityPolicy } from '@/api';

import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

vi.mock('@/hooks/useCluster.ts', () => ({
    useCluster: () => ({
        clusterId: '',
        clusters: [],
    }),
}));

import { SiteSecuritySettings } from './SiteSecuritySettings.tsx';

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

function samplePolicy(): SecurityPolicy {
    return {
        waf: {
            enabled: true,
            trusted_proxy_chain: false,
            trusted_proxies: [],
            body_inspect_limit_bytes: 65_536,
            body_over_limit_action: 'PARTIAL',
            rule_sets: [
                {
                    id: 'set-1',
                    name: 'Admin protection',
                    enabled: true,
                    rules: [
                        {
                            id: 'rule-1',
                            name: 'Allow only GET on health',
                            enabled: true,
                            type: 'MATCH',
                            conditions: {
                                operator: 'AND',
                                groups: [
                                    {
                                        id: 'group-1',
                                        operator: 'AND',
                                        conditions: [
                                            {
                                                id: 'cond-1',
                                                field: 'METHOD',
                                                operator: 'NOT_EQUALS',
                                                value: 'GET',
                                            },
                                        ],
                                    },
                                ],
                            },
                            action: {
                                type: 'BLOCK',
                                status_code: 403,
                            },
                        },
                    ],
                },
            ],
        },
    };
}

function Harness({
    initialPolicy,
    onPolicyChange,
}: {
    initialPolicy: SecurityPolicy;
    onPolicyChange?: (policy: SecurityPolicy) => void;
}) {
    const [policy, setPolicy] = useState(initialPolicy);
    return (
        <SiteSecuritySettings
            isDirty={false}
            policy={policy}
            renderDSL={async () => ({ source: '' })}
            saving={false}
            validateDSL={async () => ({ valid: true, source: '', diagnostics: [] })}
            onChange={(next) => {
                setPolicy(next);
                onPolicyChange?.(next);
            }}
            onDiscard={() => undefined}
            onSave={() => undefined}
        />
    );
}

afterEach(() => {
    cleanup();
});

describe('SiteSecuritySettings', () => {
    test('allows renaming an existing rule set inline and auto-focuses rename for a newly added rule set', async () => {
        const user = userEvent.setup();
        let latest = samplePolicy();
        render(
            <Harness
                initialPolicy={latest}
                onPolicyChange={(next) => {
                    latest = next;
                }}
            />
        );

        await user.click(screen.getByRole('button', { name: 'Rename Admin protection' }));
        const input = screen.getByLabelText('Rule set name') as HTMLInputElement;
        await user.clear(input);
        await user.type(input, 'API gateway rules{Enter}');

        expect(latest.waf.rule_sets[0].name).toBe('API gateway rules');
        expect(screen.getByText('API gateway rules')).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Add rule set' }));
        const newInput = screen.getByLabelText('Rule set name') as HTMLInputElement;
        expect(newInput.value).toBe('Custom rule set');
        await user.clear(newInput);
        await user.type(newInput, 'Bot mitigation{Enter}');

        expect(latest.waf.rule_sets[0].name).toBe('Bot mitigation');
        expect(screen.getByText('Bot mitigation')).toBeTruthy();
    });

    test('edits legacy NOT_EQUALS as Equals with the NOT toggle', async () => {
        const user = userEvent.setup();
        let latest = samplePolicy();
        render(
            <Harness
                initialPolicy={latest}
                onPolicyChange={(next) => {
                    latest = next;
                }}
            />
        );

        expect(screen.getByText(/NOT Method = "GET"/)).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Edit Allow only GET on health' }));

        const dialog = screen.getByRole('dialog');
        expect(within(dialog).getByText('(not http.request.method eq "GET")')).toBeTruthy();

        const negate = within(dialog).getByRole('button', { name: 'Negate condition 1' });
        expect(negate.getAttribute('aria-pressed')).toBe('true');
        await user.click(negate);
        expect(within(dialog).getByText('(http.request.method eq "GET")')).toBeTruthy();
        await user.click(negate);

        const matchTab = within(dialog).getByRole('tab', { name: 'Request match' });
        expect(matchTab.getAttribute('aria-selected')).toBe('true');

        const nameInput = within(dialog).getByLabelText('Rule name');
        expect(nameInput.className).toContain('input--full-width');
        await user.clear(nameInput);
        await user.type(nameInput, 'Block non-POST mutations');

        const valueInput = within(dialog).getByLabelText('Condition 1 match value');
        expect(valueInput.className).toContain('input--full-width');
        await user.clear(valueInput);
        await user.type(valueInput, 'POST');

        expect(within(dialog).getByText('(not http.request.method eq "POST")')).toBeTruthy();

        await user.click(within(dialog).getByRole('button', { name: 'Save rule' }));

        expect(latest.waf.rule_sets[0].rules[0].name).toBe('Block non-POST mutations');
        expect(latest.waf.rule_sets[0].rules[0].conditions.groups[0].conditions[0]).toMatchObject({
            operator: 'EQUALS',
            negate: true,
            value: 'POST',
        });
    });

    test('duplicates a rule with fresh IDs and filters rules by search query', async () => {
        const user = userEvent.setup();
        let latest = samplePolicy();
        render(
            <Harness
                initialPolicy={latest}
                onPolicyChange={(next) => {
                    latest = next;
                }}
            />
        );

        await user.click(
            screen.getByRole('button', { name: 'Duplicate Allow only GET on health' })
        );

        const rules = latest.waf.rule_sets[0].rules;
        expect(rules).toHaveLength(2);
        expect(rules[1].name).toBe('Allow only GET on health (copy)');
        expect(rules[1].id).not.toBe(rules[0].id);
        expect(rules[1].conditions.groups[0].id).not.toBe(rules[0].conditions.groups[0].id);
        expect(rules[1].conditions.groups[0].conditions[0].id).not.toBe(
            rules[0].conditions.groups[0].conditions[0].id
        );

        const filterInput = screen.getByLabelText('Filter rule sets and rules');
        await user.type(filterInput, 'no-such-rule');
        expect(screen.getByText(/No rule sets or rules match/)).toBeTruthy();

        await user.click(screen.getByRole('button', { name: 'Clear filter' }));
        expect(screen.getByText('Allow only GET on health (copy)')).toBeTruthy();
    });

    test('shows inline validation message in rule editor when match value is cleared', async () => {
        const user = userEvent.setup();
        render(<Harness initialPolicy={samplePolicy()} />);

        await user.click(screen.getByRole('button', { name: 'Edit Allow only GET on health' }));
        const dialog = screen.getByRole('dialog');
        const valueInput = within(dialog).getByLabelText('Condition 1 match value');
        await user.clear(valueInput);

        expect(within(dialog).getByText('Enter a match value for every condition.')).toBeTruthy();
        expect(
            (within(dialog).getByRole('button', { name: 'Save rule' }) as HTMLButtonElement)
                .disabled
        ).toBe(true);
    });

    test('supports custom headings and cluster inheritance notice', () => {
        const emptyPolicy: SecurityPolicy = {
            waf: {
                enabled: true,
                trusted_proxy_chain: false,
                trusted_proxies: [],
                rule_sets: [],
            },
        };
        render(
            <SiteSecuritySettings
                emptyTitle='No cluster WAF rule sets configured.'
                inheritedNotice={<div>Inherited 5 cluster rule sets</div>}
                isDirty={false}
                policy={emptyPolicy}
                renderDSL={async () => ({ source: '' })}
                saving={false}
                title='Cluster global WAF'
                validateDSL={async () => ({ valid: true, source: '', diagnostics: [] })}
                onChange={() => undefined}
                onDiscard={() => undefined}
                onSave={() => undefined}
            />
        );

        expect(screen.getByText('Cluster global WAF')).toBeTruthy();
        expect(screen.getByText('No cluster WAF rule sets configured.')).toBeTruthy();
        expect(screen.getByText('Inherited 5 cluster rule sets')).toBeTruthy();
    });
});
