import type { ReactNode } from 'react';
import type { CacheKeyConfig, CacheKeyPart, CachePolicy, CacheRule } from '@/api';

import {
    closestCenter,
    DndContext,
    type DragEndEvent,
    KeyboardSensor,
    PointerSensor,
    TouchSensor,
    useSensor,
    useSensors,
} from '@dnd-kit/core';
import {
    arrayMove,
    SortableContext,
    sortableKeyboardCoordinates,
    useSortable,
    verticalListSortingStrategy,
} from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { Button, Checkbox, CheckboxGroup, Input, Tooltip } from '@heroui/react';
import {
    ChevronDown,
    ChevronRight,
    ChevronsDownUp,
    ChevronsUpDown,
    Clock3,
    Copy,
    Globe2,
    GripVertical,
    KeyRound,
    LockKeyhole,
    Pencil,
    Plus,
    Save,
    Search,
    SlidersHorizontal,
    Trash2,
    X,
} from 'lucide-react';
import { useMemo, useRef, useState } from 'react';

import { ContentCard } from '@/components/ContentCard.tsx';
import {
    BYPASS_DIRECTIVE_PATTERN,
    BypassDirectivesEditor,
    bypassDirectivesValid,
    CACHE_KEY_PART_DETAILS,
    CACHE_KEY_PART_ORDER,
    CacheMethodsPicker,
    COOKIE_NAME_PATTERN,
    cacheKeyValid,
    canonicalHeaderName,
    DEFAULT_BYPASS_DIRECTIVES,
    DEFAULT_CACHE_METHODS,
    defaultCacheKey,
    defaultCacheStale,
    HEADER_NAME_PATTERN,
    MAX_CACHE_SECONDS,
    SettingToggle,
    splitCommaValues,
    staleConfigValid,
} from '@/components/cacheShared.tsx';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { DurationInput, formatDuration } from '@/components/DurationInput.tsx';
import { FormField } from '@/components/FormField.tsx';
import { SelectField } from '@/components/SelectField.tsx';
import { SettingsActionBar } from '@/components/SettingsActionBar.tsx';
import { type DialogVisibility, useDialogState } from '@/hooks/useDialogState.ts';

type Conditions = NonNullable<CacheRule['conditions']>;
type ConditionGroup = NonNullable<Conditions['groups']>[number];
type Condition = NonNullable<ConditionGroup['rules']>[number];

interface SiteCacheRulesProps {
    cache: CachePolicy;
    isDirty: boolean;
    saving: boolean;
    onChange: (cache: CachePolicy) => void;
    onDiscard: () => void;
    onSave: () => void;
    title?: string;
    emptyTitle?: string;
    emptyDescription?: string;
    saveLabel?: string;
    inheritedNotice?: ReactNode;
    inheritedRules?: CacheRule[];
    inheritedRulesLabel?: string;
    saveDisabled?: boolean;
    validationError?: string;
    clusterDefaults?: {
        methods?: string[];
        bypass_cache_control?: string[];
    };
}

const ruleLabels: Record<string, string> = {
    PATH_PREFIX: 'Path prefix',
    EXTENSION: 'File extension',
    PATH_REGEX: 'Path regular expression',
    ALL: 'All requests',
};
const ttlPresets: { label: string; seconds: number }[] = [
    { label: '1 min', seconds: 60 },
    { label: '5 min', seconds: 300 },
    { label: '1 hr', seconds: 3600 },
    { label: '1 day', seconds: 86_400 },
    { label: '7 days', seconds: 604_800 },
];
const ruleTemplates: { label: string; description: string; build: () => CacheRule }[] = [
    {
        label: 'Static assets',
        description: 'Cache css, js, images & fonts for 7 days (ignore query strings)',
        build: () => ({
            name: 'Static assets',
            ttl: {
                default_seconds: 604_800,
                status: { '200': 604_800, '404': 60 },
                client_seconds: 604_800,
            },
            conditions: {
                group_operator: 'OR',
                groups: [
                    {
                        operator: 'OR',
                        rules: [
                            {
                                type: 'EXTENSION',
                                values: ['css', 'js', 'png', 'jpg', 'svg', 'woff2'],
                            },
                        ],
                    },
                ],
            },
            cache_key: {
                parts: ['METHOD', 'HOST', 'PATH'],
                headers: [],
                query: { normalize: true },
                cookies: [],
            },
        }),
    },
    {
        label: 'Media prefix',
        description: 'Cache /assets/ and /static/ with byte-range support for 1 day',
        build: () => ({
            name: 'Static paths',
            ttl: { default_seconds: 86_400, status: {}, client_seconds: 86_400 },
            conditions: {
                group_operator: 'OR',
                groups: [
                    {
                        operator: 'OR',
                        rules: [{ type: 'PATH_PREFIX', values: ['/assets/', '/static/'] }],
                    },
                ],
            },
            cache_range_requests: true,
        }),
    },
    {
        label: 'HTML pages',
        description: 'Short 5 minute edge cache with status & SWR overrides',
        build: () => ({
            name: 'HTML pages',
            ttl: {
                default_seconds: 300,
                status: { '200': 300, '301': 3600, '404': 60 },
                client_seconds: 60,
                override_client_ttl: true,
            },
            conditions: {
                group_operator: 'OR',
                groups: [
                    { operator: 'OR', rules: [{ type: 'EXTENSION', values: ['html', 'htm'] }] },
                ],
            },
            cache_range_requests: false,
            stale: { enabled: true, if_error_seconds: 86_400, while_revalidate_seconds: 30 },
        }),
    },
    {
        label: 'Catch-all fallback',
        description: 'Match remaining cacheable requests (stays last)',
        build: () => ({
            name: 'Default cache',
            ttl: { default_seconds: 300, status: { '200': 300, '404': 60 }, client_seconds: 300 },
            conditions: {
                group_operator: 'OR',
                groups: [{ operator: 'OR', rules: [{ type: 'ALL' }] }],
            },
        }),
    },
];

function newCacheRule(index: number): CacheRule {
    return {
        name: `Cache rule ${index + 1}`,
        ttl: { default_seconds: 300, status: {}, client_seconds: 300 },
        conditions: {
            group_operator: 'OR',
            groups: [{ operator: 'OR', rules: [{ type: 'PATH_PREFIX', values: ['/assets/'] }] }],
        },
    };
}

function cloneRule(rule: CacheRule): CacheRule {
    return JSON.parse(JSON.stringify(rule)) as CacheRule;
}

function uniqueCopyName(baseName: string, rules: CacheRule[]) {
    const existing = new Set(rules.map((rule) => (rule.name ?? '').trim().toLowerCase()));
    const root = baseName.trim() || 'Cache rule';
    let candidate = `${root} (copy)`.slice(0, 80);
    let suffix = 2;
    while (existing.has(candidate.toLowerCase())) {
        const tag = ` (copy ${suffix})`;
        candidate = `${root.slice(0, Math.max(1, 80 - tag.length))}${tag}`;
        suffix++;
    }
    return candidate;
}

function ruleHasAll(rule: CacheRule) {
    return (rule.conditions?.groups ?? []).some((group) =>
        group.rules?.some((condition) => condition.type === 'ALL')
    );
}

function normalizeRuleOrder(rules: CacheRule[]) {
    const regular = rules.filter((rule) => !ruleHasAll(rule));
    const catchAll = rules.filter((rule) => ruleHasAll(rule));
    return [...regular, ...catchAll];
}

function conditionsValid(conditions: CacheRule['conditions']) {
    const groups = conditions?.groups ?? [];
    const allConditions = groups.flatMap((group) => group.rules ?? []);
    return (
        groups.length >= 1 &&
        groups.length <= 16 &&
        (conditions?.group_operator === 'AND' || conditions?.group_operator === 'OR') &&
        groups.every(
            (group) =>
                (group.operator === 'AND' || group.operator === 'OR') &&
                (group.rules?.length ?? 0) >= 1 &&
                (group.rules?.length ?? 0) <= 32 &&
                (group.rules ?? []).every((condition) => {
                    if (condition.type === 'ALL') {
                        return groups.length === 1 && group.rules?.length === 1;
                    }
                    if (condition.type === 'PATH_REGEX') return Boolean(condition.value?.trim());
                    if (condition.type === 'PATH_PREFIX') {
                        return Boolean(
                            condition.values?.length &&
                                condition.values.every((value) => value.startsWith('/'))
                        );
                    }
                    return condition.type === 'EXTENSION' && Boolean(condition.values?.length);
                })
        ) &&
        (allConditions.every((condition) => condition.type !== 'ALL') || allConditions.length === 1)
    );
}

export function cacheRuleValid(rule: CacheRule) {
    const ttl = rule.ttl;
    return (
        Boolean(rule.name?.trim()) &&
        (rule.name?.trim().length ?? 0) <= 80 &&
        (ttl?.default_seconds ?? 0) >= 1 &&
        (ttl?.default_seconds ?? 0) <= MAX_CACHE_SECONDS &&
        (!ttl?.override_client_ttl ||
            ((ttl.client_seconds ?? -1) >= 0 && (ttl.client_seconds ?? -1) <= MAX_CACHE_SECONDS)) &&
        Object.entries(ttl?.status ?? {}).every(
            ([status, seconds]) =>
                /^[1-5][0-9]{2}$/.test(status) && seconds >= 1 && seconds <= MAX_CACHE_SECONDS
        ) &&
        conditionsValid(rule.conditions) &&
        (!rule.cache_key || cacheKeyValid(rule.cache_key)) &&
        (!rule.bypass_cache_control || bypassDirectivesValid(rule.bypass_cache_control)) &&
        (!rule.stale || staleConfigValid(rule.stale))
    );
}

function conditionTextSummary(condition: Condition): string {
    if (condition.type === 'ALL') return 'All remaining requests';
    if (condition.type === 'PATH_REGEX') return `path matches ${condition.value || '…'}`;
    if (condition.type === 'EXTENSION') {
        const list = (condition.values ?? []).map((item) => `.${item.replace(/^\./, '')}`);
        return `extension in ${list.join(', ') || '…'}`;
    }
    return `path starts with ${(condition.values ?? []).join(', ') || '…'}`;
}

function ruleSearchableText(rule: CacheRule) {
    const parts = [rule.name ?? ''];
    for (const group of rule.conditions?.groups ?? []) {
        for (const condition of group.rules ?? []) {
            parts.push(condition.type ?? '');
            parts.push(conditionTextSummary(condition));
            if (condition.value) parts.push(condition.value);
            if (condition.values) parts.push(...condition.values);
        }
    }
    for (const [status, seconds] of Object.entries(rule.ttl?.status ?? {})) {
        parts.push(status, formatDuration(seconds));
    }
    if (rule.cache_key) {
        parts.push(...(rule.cache_key.parts ?? []));
        parts.push(...(rule.cache_key.headers ?? []));
        parts.push(...(rule.cache_key.cookies ?? []));
        parts.push(...(rule.cache_key.query?.include ?? []));
        parts.push(...(rule.cache_key.query?.exclude ?? []));
    }
    if (rule.methods) parts.push(...rule.methods);
    if (rule.bypass_cache_control) parts.push(...rule.bypass_cache_control);
    return parts.join(' ').toLowerCase();
}

function cacheKeyPreviewTokens(key: CacheKeyConfig) {
    const tokens = [
        ...(key.parts ?? []).map((part) => CACHE_KEY_PART_DETAILS[part].token),
        ...(key.headers ?? []).map((header) => `{header.${header.toLowerCase()}}`),
        ...(key.cookies ?? []).map((cookie) => `{cookie.${cookie}}`),
    ];
    return tokens.join(' + ');
}

function keyedBySignature<T>(items: T[], serialize: (item: T) => string) {
    const counts = new Map<string, number>();
    return items.map((item) => {
        const base = serialize(item);
        const count = (counts.get(base) ?? 0) + 1;
        counts.set(base, count);
        return { item, key: `${base}#${count}` };
    });
}

function ConditionPill({ condition }: { condition: Condition }) {
    if (condition.type === 'ALL') {
        return (
            <span className='inline-flex items-center gap-1.5 rounded-md border border-accent/25 bg-accent/10 px-2 py-0.5 text-xs font-medium text-accent'>
                All remaining requests
            </span>
        );
    }

    const label =
        condition.type === 'EXTENSION'
            ? 'ext in'
            : condition.type === 'PATH_REGEX'
              ? 'path ~'
              : 'path prefix';
    const tokens =
        condition.type === 'PATH_REGEX'
            ? [condition.value?.trim() || '∅']
            : (condition.values ?? []).length > 0
              ? (condition.values ?? []).map((item) =>
                    condition.type === 'EXTENSION' ? `.${item.replace(/^\./, '')}` : item
                )
              : ['∅'];

    return (
        <span className='inline-flex flex-wrap items-center gap-1 rounded-md border border-border bg-surface px-2 py-0.5 text-xs'>
            <span className='font-medium text-muted'>{label}</span>
            {keyedBySignature(tokens, (token) => token).map(({ item: token, key }) => (
                <code
                    className='rounded bg-surface-secondary px-1.5 py-0.5 font-mono text-[11px] text-foreground'
                    key={key}
                >
                    {token}
                </code>
            ))}
        </span>
    );
}

function RuleDetailsTree({ rule }: { rule: CacheRule }) {
    const groups = rule.conditions?.groups ?? [];
    const groupOperator = rule.conditions?.group_operator ?? 'OR';
    const statusEntries = Object.entries(rule.ttl?.status ?? {});
    const behaviorItems: string[] = [];

    if (rule.methods && rule.methods.length > 0) {
        behaviorItems.push(`Methods: ${rule.methods.join(', ')}`);
    }
    if (rule.bypass_cache_control !== undefined) {
        behaviorItems.push(
            rule.bypass_cache_control.length > 0
                ? `Bypass: ${rule.bypass_cache_control.join(', ')}`
                : 'Bypass: none'
        );
    }
    if (rule.request_coalescing === false) {
        behaviorItems.push('Coalescing: off');
    }
    if (rule.cache_range_requests === false) {
        behaviorItems.push('Range: off');
    }
    if (rule.stale) {
        behaviorItems.push(
            rule.stale.enabled
                ? `Stale: error ${formatDuration(rule.stale.if_error_seconds ?? 86_400)}, SWR ${formatDuration(rule.stale.while_revalidate_seconds ?? 30)}`
                : 'Stale: off'
        );
    }

    return (
        <div className='space-y-2.5 px-4 py-3'>
            <div className='space-y-2'>
                <div className='flex items-center justify-between gap-2 text-[11px] text-muted'>
                    <span className='font-medium uppercase tracking-wide'>
                        When{' '}
                        {groups.length > 1 ? `${groupOperator} groups match` : 'request matches'}
                    </span>
                    {groups.length > 1 && (
                        <span className='rounded-full border border-border bg-surface-secondary px-2 py-0.5 font-mono text-[10px] font-medium'>
                            Match {groupOperator === 'AND' ? 'ALL' : 'ANY'} group ({groupOperator})
                        </span>
                    )}
                </div>
                <div className='space-y-2'>
                    {keyedBySignature(groups, (group) => JSON.stringify(group)).map(
                        ({ item: group, key: groupKey }, groupIndex) => {
                            const groupRules = group.rules ?? [];
                            const op = group.operator ?? 'OR';
                            return (
                                <div key={groupKey}>
                                    {groupIndex > 0 && (
                                        <div className='my-1.5 flex items-center gap-2'>
                                            <span className='h-px flex-1 bg-border' />
                                            <span className='rounded border border-border bg-surface-secondary px-1.5 py-0.5 font-mono text-[10px] font-semibold text-muted'>
                                                {groupOperator}
                                            </span>
                                            <span className='h-px flex-1 bg-border' />
                                        </div>
                                    )}
                                    <div className='flex flex-wrap items-center gap-1.5 rounded-lg border border-border/80 bg-surface-secondary/25 px-3 py-2'>
                                        {groupRules.length > 1 && (
                                            <span className='mr-1 rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted'>
                                                {op}
                                            </span>
                                        )}
                                        {keyedBySignature(groupRules, (cond) =>
                                            JSON.stringify(cond)
                                        ).map(({ item: condition, key: condKey }, condIndex) => (
                                            <div
                                                className='flex flex-wrap items-center gap-1.5'
                                                key={condKey}
                                            >
                                                {condIndex > 0 && (
                                                    <span className='font-mono text-[10px] font-semibold text-muted'>
                                                        {op.toLowerCase()}
                                                    </span>
                                                )}
                                                <ConditionPill condition={condition} />
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            );
                        }
                    )}
                </div>
            </div>

            {statusEntries.length > 0 && (
                <div className='flex flex-wrap items-center gap-1.5 border-t border-border/60 pt-2.5 text-xs'>
                    <span className='font-medium text-muted'>Status TTL overrides:</span>
                    {statusEntries.map(([status, seconds]) => (
                        <span
                            className='inline-flex items-center gap-1 rounded-md border border-border bg-surface-secondary/40 px-2 py-0.5 font-mono text-[11px]'
                            key={status}
                        >
                            <span className='font-semibold text-foreground'>{status}</span>
                            <span className='text-muted'>→</span>
                            <span>{formatDuration(seconds)}</span>
                        </span>
                    ))}
                </div>
            )}

            {(rule.cache_key || behaviorItems.length > 0) && (
                <div className='flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-border/60 pt-2.5 text-xs text-muted'>
                    {rule.cache_key && (
                        <span className='inline-flex flex-wrap items-center gap-1.5'>
                            <span className='font-medium'>Key:</span>
                            <code className='rounded bg-surface-secondary px-1.5 py-0.5 font-mono text-[11px] text-foreground'>
                                {cacheKeyPreviewTokens(rule.cache_key)}
                            </code>
                            {(rule.cache_key.query?.include?.length ?? 0) > 0 && (
                                <span className='font-mono text-[11px]'>
                                    (include: {rule.cache_key.query?.include?.join(', ')})
                                </span>
                            )}
                            {(rule.cache_key.query?.exclude?.length ?? 0) > 0 && (
                                <span className='font-mono text-[11px]'>
                                    (exclude: {rule.cache_key.query?.exclude?.join(', ')})
                                </span>
                            )}
                        </span>
                    )}
                    {behaviorItems.map((item) => (
                        <span
                            className='inline-flex items-center rounded-md border border-border/80 bg-surface-secondary/35 px-2 py-0.5 font-mono text-[11px] text-foreground'
                            key={item}
                        >
                            {item}
                        </span>
                    ))}
                </div>
            )}
        </div>
    );
}

function CacheRuleCard({
    rule,
    orderIndex,
    sortableId,
    canReorder,
    expanded,
    readOnly,
    onToggleExpanded,
    onEdit,
    onDuplicate,
    onRemove,
}: {
    rule: CacheRule;
    orderIndex: number;
    sortableId: string;
    canReorder: boolean;
    expanded: boolean;
    readOnly?: boolean;
    onToggleExpanded: () => void;
    onEdit?: () => void;
    onDuplicate?: () => void;
    onRemove?: () => void;
}) {
    const isCatchAll = ruleHasAll(rule);
    const dragEnabled = canReorder && !isCatchAll && !readOnly;
    const sortable = useSortable({ id: sortableId, disabled: !dragEnabled });
    const style = {
        transform: CSS.Transform.toString(sortable.transform),
        transition: sortable.transition,
    };
    const invalid = !cacheRuleValid(rule);
    const edgeSeconds = rule.ttl?.default_seconds ?? 300;
    const browserOverride = rule.ttl?.override_client_ttl;
    const browserSeconds = rule.ttl?.client_seconds ?? 0;
    const statusCount = Object.keys(rule.ttl?.status ?? {}).length;

    return (
        <div
            ref={sortable.setNodeRef}
            style={style}
            className={`overflow-hidden rounded-xl border bg-surface transition-colors ${
                invalid
                    ? 'border-danger/50'
                    : readOnly
                      ? 'border-border/80 bg-surface-secondary/15'
                      : 'border-border'
            }`}
        >
            <div className='flex flex-wrap items-center gap-2 border-b border-border/80 bg-surface-secondary/20 px-3 py-2.5'>
                {!readOnly && (
                    <Tooltip>
                        <Tooltip.Trigger>
                            <button
                                {...sortable.attributes}
                                {...sortable.listeners}
                                aria-label={`Reorder ${rule.name || `rule ${orderIndex + 1}`}`}
                                className={`rounded-md p-1.5 text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                                    dragEnabled
                                        ? 'cursor-grab hover:bg-surface-secondary hover:text-foreground'
                                        : 'cursor-not-allowed opacity-35'
                                }`}
                                disabled={!dragEnabled}
                                type='button'
                            >
                                <GripVertical className='h-4 w-4' />
                            </button>
                        </Tooltip.Trigger>
                        <Tooltip.Content>
                            {isCatchAll
                                ? 'All requests rule stays last'
                                : canReorder
                                  ? 'Drag to reorder priority'
                                  : 'Clear filter to reorder'}
                        </Tooltip.Content>
                    </Tooltip>
                )}

                <button
                    aria-expanded={expanded}
                    aria-label={`${expanded ? 'Collapse' : 'Expand'} ${rule.name || 'rule'}`}
                    className='rounded-md p-1 text-muted hover:bg-surface-secondary hover:text-foreground'
                    type='button'
                    onClick={onToggleExpanded}
                >
                    {expanded ? (
                        <ChevronDown className='h-4 w-4' />
                    ) : (
                        <ChevronRight className='h-4 w-4' />
                    )}
                </button>

                <button
                    className={`flex min-w-0 flex-1 flex-wrap items-center gap-2 text-left ${
                        readOnly ? 'cursor-default' : 'cursor-pointer'
                    }`}
                    type='button'
                    onClick={() => {
                        if (!readOnly) onEdit?.();
                    }}
                >
                    <span className='rounded-md bg-surface-secondary px-1.5 py-0.5 font-mono text-[11px] tabular text-muted'>
                        #{String(orderIndex + 1).padStart(2, '0')}
                    </span>
                    <span className='truncate text-sm font-semibold text-foreground'>
                        {rule.name || 'Untitled cache rule'}
                    </span>
                    {readOnly && (
                        <span className='inline-flex items-center gap-1 rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                            <Globe2 className='h-3 w-3' />
                            Cluster
                        </span>
                    )}
                    {isCatchAll && (
                        <span className='rounded-full border border-accent/25 bg-accent/10 px-2 py-0.5 text-[11px] font-medium text-accent'>
                            Catch-all · Pinned last
                        </span>
                    )}
                    <span className='rounded-full border border-success/25 bg-success/10 px-2 py-0.5 text-[11px] font-medium text-success'>
                        Edge {formatDuration(edgeSeconds)}
                    </span>
                    {browserOverride && (
                        <span className='rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                            Browser{' '}
                            {browserSeconds === 0 ? 'no-cache' : formatDuration(browserSeconds)}
                        </span>
                    )}
                    {statusCount > 0 && (
                        <span className='rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                            {statusCount} status {statusCount === 1 ? 'override' : 'overrides'}
                        </span>
                    )}
                    {rule.cache_key && (
                        <span className='rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                            Custom key
                        </span>
                    )}
                </button>

                {!readOnly && (
                    <div className='flex items-center gap-1'>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label={`Edit ${rule.name}`}
                                    size='sm'
                                    variant='ghost'
                                    onPress={onEdit}
                                >
                                    <Pencil className='h-4 w-4' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Edit rule</Tooltip.Content>
                        </Tooltip>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label={`Duplicate ${rule.name}`}
                                    size='sm'
                                    variant='ghost'
                                    onPress={onDuplicate}
                                >
                                    <Copy className='h-4 w-4' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Duplicate rule</Tooltip.Content>
                        </Tooltip>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label={`Delete ${rule.name}`}
                                    size='sm'
                                    variant='ghost'
                                    onPress={onRemove}
                                >
                                    <Trash2 className='h-4 w-4 text-danger' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Delete rule</Tooltip.Content>
                        </Tooltip>
                    </div>
                )}
            </div>

            {expanded &&
                (readOnly ? (
                    <div>
                        <RuleDetailsTree rule={rule} />
                    </div>
                ) : (
                    <button
                        className='block w-full cursor-pointer text-left transition-colors hover:bg-surface-secondary/10'
                        type='button'
                        onClick={onEdit}
                    >
                        <RuleDetailsTree rule={rule} />
                    </button>
                ))}
        </div>
    );
}

function RuleKeySection({
    cacheKey,
    onChange,
}: {
    cacheKey: CacheKeyConfig | undefined;
    onChange: (next: CacheKeyConfig | undefined) => void;
}) {
    const [headerDraft, setHeaderDraft] = useState('');
    const [cookieDraft, setCookieDraft] = useState('');
    const activeKey = cacheKey ?? defaultCacheKey();
    const [includeDraft, setIncludeDraft] = useState(() =>
        (activeKey.query?.include ?? []).join(', ')
    );
    const [excludeDraft, setExcludeDraft] = useState(() =>
        (activeKey.query?.exclude ?? []).join(', ')
    );

    const enabled = cacheKey !== undefined;
    const parts = activeKey.parts ?? ['METHOD', 'HOST', 'PATH', 'QUERY'];
    const headers = activeKey.headers ?? [];
    const cookies = activeKey.cookies ?? [];
    const queryNormalize = activeKey.query?.normalize !== false;

    const normalizedHeader = canonicalHeaderName(headerDraft);
    const headerManaged = normalizedHeader.toLowerCase() === 'accept-encoding';
    const headerValid =
        HEADER_NAME_PATTERN.test(headerDraft.trim()) &&
        !headerManaged &&
        !headers.some((h) => h.toLowerCase() === normalizedHeader.toLowerCase());
    const cookieName = cookieDraft.trim();
    const cookieValid = COOKIE_NAME_PATTERN.test(cookieName) && !cookies.includes(cookieName);

    const updateKey = (patch: Partial<CacheKeyConfig>) => {
        onChange({ ...activeKey, ...patch });
    };

    const addHeader = () => {
        if (!headerValid) return;
        updateKey({ headers: [...headers, normalizedHeader].sort((a, b) => a.localeCompare(b)) });
        setHeaderDraft('');
    };

    const addCookie = () => {
        if (!cookieValid) return;
        updateKey({ cookies: [...cookies, cookieName].sort((a, b) => a.localeCompare(b)) });
        setCookieDraft('');
    };

    return (
        <div className='space-y-4'>
            <SettingToggle
                description='Default key uses Method + Host + Path + Sorted Query. Enable to customize per-rule key parts, query filtering, headers, or cookies.'
                label='Customize cache key template'
                selected={enabled}
                onChange={(next) => onChange(next ? defaultCacheKey() : undefined)}
            />
            {enabled && (
                <div className='space-y-4 rounded-xl border border-border bg-surface-secondary/20 p-4'>
                    <div>
                        <div className='mb-2 text-xs font-semibold text-muted'>
                            Request components
                        </div>
                        <CheckboxGroup
                            aria-label='Rule cache key parts'
                            className='grid gap-2 sm:grid-cols-2'
                            value={parts}
                            onChange={(values) =>
                                updateKey({
                                    parts: CACHE_KEY_PART_ORDER.filter(
                                        (part) => part === 'PATH' || values.includes(part)
                                    ),
                                })
                            }
                        >
                            {CACHE_KEY_PART_ORDER.map((part: CacheKeyPart) => {
                                const detail = CACHE_KEY_PART_DETAILS[part];
                                return (
                                    <Checkbox
                                        className='mt-0 rounded-lg border border-border/70 bg-surface px-3 py-2.5'
                                        isDisabled={part === 'PATH'}
                                        key={part}
                                        value={part}
                                    >
                                        <Checkbox.Content className='flex w-full items-center gap-2.5'>
                                            <Checkbox.Control>
                                                <Checkbox.Indicator />
                                            </Checkbox.Control>
                                            <span className='min-w-0 flex-1'>
                                                <span className='flex items-center gap-1.5 text-xs font-medium'>
                                                    {detail.label}
                                                    {part === 'PATH' && (
                                                        <LockKeyhole className='h-3 w-3 text-muted' />
                                                    )}
                                                </span>
                                                <code className='text-[11px] text-muted'>
                                                    {detail.token}
                                                </code>
                                            </span>
                                        </Checkbox.Content>
                                    </Checkbox>
                                );
                            })}
                        </CheckboxGroup>
                    </div>

                    {parts.includes('QUERY') && (
                        <div className='space-y-3 border-t border-border/70 pt-3'>
                            <SettingToggle
                                description='Sort query parameters alphabetically so ?b=2&a=1 and ?a=1&b=2 share one cached copy.'
                                label='Normalize query string'
                                selected={queryNormalize}
                                onChange={(normalize) =>
                                    updateKey({ query: { ...activeKey.query, normalize } })
                                }
                            />
                            <div className='grid gap-3 sm:grid-cols-2'>
                                <FormField
                                    hint='Whitelist query params in key (mutually exclusive with exclude).'
                                    htmlFor='rule-key-query-include'
                                    label='Include query params'
                                >
                                    <Input
                                        id='rule-key-query-include'
                                        placeholder='page, sort'
                                        value={includeDraft}
                                        variant='secondary'
                                        onChange={(event) => {
                                            setIncludeDraft(event.target.value);
                                            const include = splitCommaValues(event.target.value);
                                            updateKey({
                                                query: {
                                                    ...activeKey.query,
                                                    include,
                                                    exclude:
                                                        include.length > 0
                                                            ? []
                                                            : activeKey.query?.exclude,
                                                },
                                            });
                                            if (include.length > 0) setExcludeDraft('');
                                        }}
                                    />
                                </FormField>
                                <FormField
                                    hint='Drop tracking params from key (supports * prefix, e.g. utm_*).'
                                    htmlFor='rule-key-query-exclude'
                                    label='Exclude query params'
                                >
                                    <Input
                                        id='rule-key-query-exclude'
                                        placeholder='utm_*, fbclid'
                                        value={excludeDraft}
                                        variant='secondary'
                                        onChange={(event) => {
                                            setExcludeDraft(event.target.value);
                                            const exclude = splitCommaValues(event.target.value);
                                            updateKey({
                                                query: {
                                                    ...activeKey.query,
                                                    exclude,
                                                    include:
                                                        exclude.length > 0
                                                            ? []
                                                            : activeKey.query?.include,
                                                },
                                            });
                                            if (exclude.length > 0) setIncludeDraft('');
                                        }}
                                    />
                                </FormField>
                            </div>
                        </div>
                    )}

                    <div className='grid gap-4 border-t border-border/70 pt-3 sm:grid-cols-2'>
                        <FormField
                            error={
                                headerDraft && !headerValid
                                    ? headerManaged
                                        ? 'Accept-Encoding is handled automatically.'
                                        : 'Enter a unique valid header name.'
                                    : undefined
                            }
                            htmlFor='rule-key-header'
                            label='Vary by request header'
                        >
                            <div className='space-y-2'>
                                <div className='flex gap-2'>
                                    <Input
                                        id='rule-key-header'
                                        placeholder='Accept-Language'
                                        value={headerDraft}
                                        variant='secondary'
                                        onChange={(event) => setHeaderDraft(event.target.value)}
                                        onKeyDown={(event) => {
                                            if (event.key === 'Enter') {
                                                event.preventDefault();
                                                addHeader();
                                            }
                                        }}
                                    />
                                    <Button
                                        isDisabled={!headerValid}
                                        size='sm'
                                        variant='secondary'
                                        onPress={addHeader}
                                    >
                                        Add
                                    </Button>
                                </div>
                                {headers.length > 0 && (
                                    <div className='flex flex-wrap gap-1.5'>
                                        {headers.map((header) => (
                                            <span
                                                className='inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-xs'
                                                key={header}
                                            >
                                                {header}
                                                <button
                                                    aria-label={`Remove header ${header}`}
                                                    className='text-muted hover:text-foreground'
                                                    type='button'
                                                    onClick={() =>
                                                        updateKey({
                                                            headers: headers.filter(
                                                                (item) => item !== header
                                                            ),
                                                        })
                                                    }
                                                >
                                                    <X className='h-3 w-3' />
                                                </button>
                                            </span>
                                        ))}
                                    </div>
                                )}
                            </div>
                        </FormField>

                        <FormField
                            error={
                                cookieDraft && !cookieValid
                                    ? 'Enter a unique valid cookie name.'
                                    : undefined
                            }
                            htmlFor='rule-key-cookie'
                            label='Vary by cookie (low-cardinality only)'
                        >
                            <div className='space-y-2'>
                                <div className='flex gap-2'>
                                    <Input
                                        id='rule-key-cookie'
                                        placeholder='locale'
                                        value={cookieDraft}
                                        variant='secondary'
                                        onChange={(event) => setCookieDraft(event.target.value)}
                                        onKeyDown={(event) => {
                                            if (event.key === 'Enter') {
                                                event.preventDefault();
                                                addCookie();
                                            }
                                        }}
                                    />
                                    <Button
                                        isDisabled={!cookieValid}
                                        size='sm'
                                        variant='secondary'
                                        onPress={addCookie}
                                    >
                                        Add
                                    </Button>
                                </div>
                                {cookies.length > 0 && (
                                    <div className='flex flex-wrap gap-1.5'>
                                        {cookies.map((cookie) => (
                                            <span
                                                className='inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-xs'
                                                key={cookie}
                                            >
                                                {cookie}
                                                <button
                                                    aria-label={`Remove cookie ${cookie}`}
                                                    className='text-muted hover:text-foreground'
                                                    type='button'
                                                    onClick={() =>
                                                        updateKey({
                                                            cookies: cookies.filter(
                                                                (item) => item !== cookie
                                                            ),
                                                        })
                                                    }
                                                >
                                                    <X className='h-3 w-3' />
                                                </button>
                                            </span>
                                        ))}
                                    </div>
                                )}
                            </div>
                        </FormField>
                    </div>
                </div>
            )}
        </div>
    );
}

function RuleBehaviorSection({
    draft,
    clusterDefaults,
    onChange,
}: {
    draft: CacheRule;
    clusterDefaults?: SiteCacheRulesProps['clusterDefaults'];
    onChange: (next: CacheRule) => void;
}) {
    const defaultMethods = clusterDefaults?.methods ?? DEFAULT_CACHE_METHODS;
    const defaultBypass = clusterDefaults?.bypass_cache_control ?? DEFAULT_BYPASS_DIRECTIVES;
    const coalescing = draft.request_coalescing ?? true;
    const rangeRequests = draft.cache_range_requests ?? true;
    const stale = draft.stale ?? defaultCacheStale();
    const customMethods = draft.methods !== undefined && draft.methods.length > 0;
    const customBypass = draft.bypass_cache_control !== undefined;
    const effectiveMethods = customMethods ? (draft.methods ?? defaultMethods) : defaultMethods;
    const coalescingAllowed = effectiveMethods.every((m) => ['GET', 'HEAD', 'OPTIONS'].includes(m));

    return (
        <div className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-2'>
                <SettingToggle
                    description={
                        coalescingAllowed
                            ? 'Collapse concurrent cache misses into one origin fetch.'
                            : 'Disabled automatically when non-idempotent methods are cached.'
                    }
                    label='Request coalescing'
                    selected={coalescingAllowed && coalescing}
                    onChange={(next) => onChange({ ...draft, request_coalescing: next })}
                />
                <SettingToggle
                    description='Cache valid single byte-range responses for media/downloads.'
                    label='Cache range requests'
                    selected={rangeRequests}
                    onChange={(next) => onChange({ ...draft, cache_range_requests: next })}
                />
            </div>

            <div className='space-y-3 rounded-xl border border-border/80 bg-surface-secondary/20 p-3.5'>
                <SettingToggle
                    description='Serve expired entries during origin errors or background revalidation.'
                    label='Serve stale responses'
                    selected={stale.enabled ?? true}
                    onChange={(enabled) =>
                        onChange({
                            ...draft,
                            stale: {
                                enabled,
                                if_error_seconds: stale.if_error_seconds ?? 86_400,
                                while_revalidate_seconds: stale.while_revalidate_seconds ?? 30,
                            },
                        })
                    }
                />
                {(stale.enabled ?? true) && (
                    <div className='grid gap-3 sm:grid-cols-2'>
                        <FormField htmlFor='rule-stale-error' label='Stale on error TTL'>
                            <DurationInput
                                id='rule-stale-error'
                                maximumSeconds={MAX_CACHE_SECONDS}
                                minimumSeconds={1}
                                seconds={stale.if_error_seconds ?? 86_400}
                                onChange={(if_error_seconds) =>
                                    onChange({
                                        ...draft,
                                        stale: {
                                            ...stale,
                                            enabled: true,
                                            if_error_seconds,
                                        },
                                    })
                                }
                            />
                        </FormField>
                        <FormField htmlFor='rule-stale-swr' label='Stale while revalidate TTL'>
                            <DurationInput
                                id='rule-stale-swr'
                                maximumSeconds={MAX_CACHE_SECONDS}
                                minimumSeconds={0}
                                seconds={stale.while_revalidate_seconds ?? 30}
                                onChange={(while_revalidate_seconds) =>
                                    onChange({
                                        ...draft,
                                        stale: {
                                            ...stale,
                                            enabled: true,
                                            while_revalidate_seconds,
                                        },
                                    })
                                }
                            />
                        </FormField>
                    </div>
                )}
            </div>

            <div className='space-y-3 rounded-xl border border-border/80 bg-surface-secondary/20 p-3.5'>
                <SettingToggle
                    description={`Default from cluster: ${defaultMethods.join(', ')}`}
                    label='Override cacheable methods'
                    selected={customMethods}
                    onChange={(override) => {
                        if (!override) {
                            const { methods: _, ...rest } = draft;
                            onChange(rest);
                            return;
                        }
                        onChange({ ...draft, methods: [...defaultMethods] });
                    }}
                />
                {customMethods && (
                    <CacheMethodsPicker
                        ariaLabel='Rule cacheable methods'
                        methods={draft.methods ?? defaultMethods}
                        onChange={(methods) =>
                            onChange({
                                ...draft,
                                methods,
                                request_coalescing: methods.every((m) =>
                                    ['GET', 'HEAD', 'OPTIONS'].includes(m)
                                )
                                    ? draft.request_coalescing
                                    : false,
                            })
                        }
                    />
                )}
            </div>

            <div className='space-y-3 rounded-xl border border-border/80 bg-surface-secondary/20 p-3.5'>
                <SettingToggle
                    description={`Default from cluster: ${defaultBypass.length > 0 ? defaultBypass.join(', ') : 'none'}`}
                    label='Override bypass Cache-Control'
                    selected={customBypass}
                    onChange={(override) => {
                        if (!override) {
                            const { bypass_cache_control: _, ...rest } = draft;
                            onChange(rest);
                            return;
                        }
                        onChange({
                            ...draft,
                            bypass_cache_control: defaultBypass.filter((d) =>
                                BYPASS_DIRECTIVE_PATTERN.test(d)
                            ),
                        });
                    }}
                />
                {customBypass && (
                    <BypassDirectivesEditor
                        directives={draft.bypass_cache_control ?? []}
                        inputId='rule-bypass-custom'
                        onChange={(bypass_cache_control) =>
                            onChange({ ...draft, bypass_cache_control })
                        }
                    />
                )}
            </div>
        </div>
    );
}

function RuleDialog({
    visibility,
    draft,
    editingIndex,
    existingRules,
    clusterDefaults,
    onChange,
    onClose,
    onCommit,
}: {
    visibility: DialogVisibility;
    draft: CacheRule | null;
    editingIndex: number | null;
    existingRules: CacheRule[];
    clusterDefaults?: SiteCacheRulesProps['clusterDefaults'];
    onChange: (rule: CacheRule) => void;
    onClose: () => void;
    onCommit: () => void;
}) {
    const groupKeys = useRef<string[]>([]);
    const conditionKeys = useRef<string[][]>([]);
    const statusKeys = useRef<string[]>([]);
    const [valueDrafts, setValueDrafts] = useState<Record<string, string>>({});
    const [ttlResetVersion, setTtlResetVersion] = useState(0);
    const [showKeySection, setShowKeySection] = useState(false);
    const [showBehaviorSection, setShowBehaviorSection] = useState(false);
    if (!draft) return null;

    const groups = draft.conditions?.groups ?? [];
    const statusEntries = Object.entries(draft.ttl?.status ?? {});
    const duplicateName = existingRules.some(
        (rule, index) =>
            index !== editingIndex &&
            rule.name?.trim().toLowerCase() === draft.name?.trim().toLowerCase()
    );
    const allMustBeLast =
        ruleHasAll(draft) && editingIndex !== null && editingIndex !== existingRules.length - 1;
    const duplicateAll =
        ruleHasAll(draft) &&
        editingIndex === null &&
        existingRules.some((rule) => ruleHasAll(rule));
    const valid = cacheRuleValid(draft) && !duplicateName && !allMustBeLast && !duplicateAll;

    const keySectionExpanded = showKeySection || draft.cache_key !== undefined;
    const behaviorSectionExpanded =
        showBehaviorSection ||
        draft.methods !== undefined ||
        draft.bypass_cache_control !== undefined ||
        draft.request_coalescing !== undefined ||
        draft.cache_range_requests !== undefined ||
        draft.stale !== undefined;

    const updateGroups = (next: ConditionGroup[]) =>
        onChange({
            ...draft,
            conditions: {
                ...draft.conditions,
                group_operator: draft.conditions?.group_operator ?? 'OR',
                groups: next,
            },
        });
    const updateCondition = (
        groupIndex: number,
        conditionIndex: number,
        patch: Partial<Condition>
    ) =>
        updateGroups(
            groups.map((group, currentGroup) =>
                currentGroup === groupIndex
                    ? {
                          ...group,
                          rules: (group.rules ?? []).map((condition, currentCondition) =>
                              currentCondition === conditionIndex
                                  ? { ...condition, ...patch }
                                  : condition
                          ),
                      }
                    : group
            )
        );
    const updateStatus = (index: number, status: string, seconds: number) =>
        onChange({
            ...draft,
            ttl: {
                ...draft.ttl,
                default_seconds: draft.ttl?.default_seconds ?? 300,
                status: Object.fromEntries(
                    statusEntries.map((entry, current) =>
                        current === index ? [status, seconds] : entry
                    )
                ),
            },
        });

    const addStatusRow = () => {
        const currentStatuses = draft.ttl?.status ?? {};
        const candidate =
            ['200', '301', '302', '304', '404', '410', '500', '502', '503'].find(
                (code) => !(code in currentStatuses)
            ) ?? String(200 + statusEntries.length);
        onChange({
            ...draft,
            ttl: {
                ...draft.ttl,
                default_seconds: draft.ttl?.default_seconds ?? 300,
                status: {
                    ...currentStatuses,
                    [candidate]: draft.ttl?.default_seconds ?? 300,
                },
            },
        });
    };

    const applyTemplate = (template: (typeof ruleTemplates)[number]) => {
        const built = template.build();
        setValueDrafts({});
        groupKeys.current = [];
        conditionKeys.current = [];
        statusKeys.current = [];
        setTtlResetVersion((v) => v + 1);
        onChange({
            ...built,
            name:
                editingIndex === null
                    ? existingRules.some(
                          (rule) =>
                              rule.name?.trim().toLowerCase() === built.name?.trim().toLowerCase()
                      )
                        ? uniqueCopyName(built.name ?? 'Cache rule', existingRules)
                        : built.name
                    : draft.name,
        });
    };

    return (
        <DialogShell
            icon={<Clock3 className='h-4 w-4' />}
            {...visibility}
            size='xl'
            subtitle='Define matching conditions, TTLs, and optional per-rule key template and behavior.'
            title={editingIndex === null ? 'Add cache rule' : 'Edit cache rule'}
            onOpenChange={(open) => {
                if (!open) onClose();
            }}
        >
            <div className='max-h-[75vh] space-y-6 overflow-y-auto px-6 py-5'>
                {editingIndex === null && (
                    <div className='rounded-xl border border-border bg-surface-secondary/25 p-3.5'>
                        <div className='text-xs font-semibold text-foreground'>
                            Quick starter templates
                        </div>
                        <div className='mt-2 grid gap-2 sm:grid-cols-2'>
                            {ruleTemplates.map((template) => {
                                const isAllTemplate = template.label === 'Catch-all fallback';
                                const disabled =
                                    isAllTemplate && existingRules.some((rule) => ruleHasAll(rule));
                                return (
                                    <button
                                        className='rounded-lg border border-border bg-surface px-3 py-2 text-left transition-colors hover:border-accent/50 hover:bg-surface-secondary/40 disabled:cursor-not-allowed disabled:opacity-45'
                                        disabled={disabled}
                                        key={template.label}
                                        type='button'
                                        onClick={() => applyTemplate(template)}
                                    >
                                        <div className='text-xs font-semibold text-foreground'>
                                            {template.label}
                                        </div>
                                        <div className='mt-0.5 text-[11px] text-muted'>
                                            {disabled
                                                ? 'A catch-all rule is already configured'
                                                : template.description}
                                        </div>
                                    </button>
                                );
                            })}
                        </div>
                    </div>
                )}

                <FormField
                    error={duplicateName ? 'Rule names must be unique.' : undefined}
                    htmlFor='cache-rule-name'
                    label='Rule name'
                >
                    <Input
                        autoFocus
                        id='cache-rule-name'
                        maxLength={80}
                        placeholder='e.g. Static assets, Blog pages, Catch-all'
                        value={draft.name ?? ''}
                        variant='secondary'
                        onChange={(event) => onChange({ ...draft, name: event.target.value })}
                    />
                </FormField>

                <div className='border-t border-border pt-5'>
                    <div className='mb-4'>
                        <div className='text-sm font-semibold'>Expiration</div>
                        <div className='mt-0.5 text-xs text-muted'>
                            Edge and browser freshness for responses matched by this rule.
                        </div>
                    </div>
                    <div className='grid gap-4'>
                        <FormField htmlFor='rule-edge-ttl' label='Default edge TTL'>
                            <div className='space-y-2'>
                                <DurationInput
                                    id='rule-edge-ttl'
                                    key={`edge-${ttlResetVersion}`}
                                    maximumSeconds={MAX_CACHE_SECONDS}
                                    minimumSeconds={1}
                                    seconds={draft.ttl?.default_seconds ?? 300}
                                    onChange={(default_seconds) =>
                                        onChange({
                                            ...draft,
                                            ttl: {
                                                ...draft.ttl,
                                                default_seconds,
                                                status: draft.ttl?.status ?? {},
                                            },
                                        })
                                    }
                                />
                                <div className='flex flex-wrap items-center gap-1.5'>
                                    {ttlPresets.map((preset) => {
                                        const active =
                                            (draft.ttl?.default_seconds ?? 300) === preset.seconds;
                                        return (
                                            <button
                                                className={`rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                                                    active
                                                        ? 'border-accent bg-accent/15 text-accent'
                                                        : 'border-border bg-surface-secondary/40 text-muted hover:text-foreground'
                                                }`}
                                                key={preset.seconds}
                                                type='button'
                                                onClick={() => {
                                                    setTtlResetVersion((v) => v + 1);
                                                    onChange({
                                                        ...draft,
                                                        ttl: {
                                                            ...draft.ttl,
                                                            default_seconds: preset.seconds,
                                                            status: draft.ttl?.status ?? {},
                                                        },
                                                    });
                                                }}
                                            >
                                                {preset.label}
                                            </button>
                                        );
                                    })}
                                </div>
                            </div>
                        </FormField>
                        <div className='space-y-3'>
                            <SettingToggle
                                description="Set a separate cache duration for visitors' browsers."
                                label='Override browser TTL'
                                selected={draft.ttl?.override_client_ttl ?? false}
                                onChange={(override_client_ttl) =>
                                    onChange({
                                        ...draft,
                                        ttl: {
                                            ...draft.ttl,
                                            default_seconds: draft.ttl?.default_seconds ?? 300,
                                            status: draft.ttl?.status ?? {},
                                            override_client_ttl,
                                            client_seconds: draft.ttl?.client_seconds ?? 300,
                                        },
                                    })
                                }
                            />
                            {draft.ttl?.override_client_ttl && (
                                <FormField
                                    hint='Set 0 seconds to emit Cache-Control: no-cache to browsers.'
                                    htmlFor='rule-client-ttl'
                                    label='Browser TTL'
                                >
                                    <DurationInput
                                        id='rule-client-ttl'
                                        key={`browser-${ttlResetVersion}`}
                                        maximumSeconds={MAX_CACHE_SECONDS}
                                        minimumSeconds={0}
                                        seconds={draft.ttl.client_seconds ?? 300}
                                        onChange={(client_seconds) =>
                                            onChange({
                                                ...draft,
                                                ttl: {
                                                    ...draft.ttl,
                                                    default_seconds:
                                                        draft.ttl?.default_seconds ?? 300,
                                                    status: draft.ttl?.status ?? {},
                                                    override_client_ttl: true,
                                                    client_seconds,
                                                },
                                            })
                                        }
                                    />
                                </FormField>
                            )}
                        </div>
                    </div>
                    <div className='mt-4'>
                        <div className='mb-2 flex items-center justify-between gap-3'>
                            <div>
                                <div className='text-sm font-medium'>Status TTL overrides</div>
                                <div className='text-xs text-muted'>
                                    Override edge cache duration for specific HTTP status codes.
                                </div>
                            </div>
                            <Button size='sm' variant='ghost' onPress={addStatusRow}>
                                <Plus className='mr-1.5 h-3.5 w-3.5' /> Add status
                            </Button>
                        </div>
                        <div className='space-y-2'>
                            {statusEntries.map(([status, seconds], index) => {
                                statusKeys.current[index] ??= crypto.randomUUID();
                                const statusValid = /^[1-5][0-9]{2}$/.test(status);
                                return (
                                    <div key={statusKeys.current[index]}>
                                        <div className='grid grid-cols-[minmax(0,1fr)_36px] gap-2 sm:grid-cols-[110px_minmax(0,1fr)_36px]'>
                                            <Input
                                                aria-label={`Status rule ${index + 1}`}
                                                className='col-span-2 sm:col-span-1'
                                                maxLength={3}
                                                placeholder='200'
                                                value={status}
                                                variant='secondary'
                                                onChange={(event) =>
                                                    updateStatus(index, event.target.value, seconds)
                                                }
                                            />
                                            <DurationInput
                                                id={`status-${statusKeys.current[index]}-ttl`}
                                                maximumSeconds={MAX_CACHE_SECONDS}
                                                minimumSeconds={1}
                                                seconds={seconds}
                                                onChange={(nextSeconds) =>
                                                    updateStatus(index, status, nextSeconds)
                                                }
                                            />
                                            <Button
                                                isIconOnly
                                                aria-label={`Remove status ${status}`}
                                                size='sm'
                                                variant='ghost'
                                                onPress={() => {
                                                    const next = { ...draft.ttl?.status };
                                                    delete next[status];
                                                    onChange({
                                                        ...draft,
                                                        ttl: {
                                                            ...draft.ttl,
                                                            default_seconds:
                                                                draft.ttl?.default_seconds ?? 300,
                                                            status: next,
                                                        },
                                                    });
                                                }}
                                            >
                                                <Trash2 className='h-4 w-4 text-danger' />
                                            </Button>
                                        </div>
                                        {!statusValid && (
                                            <p className='mt-1 text-xs text-danger'>
                                                Enter a 3-digit HTTP status code (100–599).
                                            </p>
                                        )}
                                    </div>
                                );
                            })}
                        </div>
                    </div>
                </div>

                <div className='border-t border-border pt-5'>
                    <div className='mb-4 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between'>
                        <div>
                            <div className='text-sm font-semibold'>Matching conditions</div>
                            <div className='mt-0.5 text-xs text-muted'>
                                Combine condition groups with AND or OR logic to control which
                                requests match.
                            </div>
                        </div>
                        <SelectField
                            ariaLabel='Combine condition groups'
                            className='min-w-48'
                            options={[
                                { id: 'OR', label: 'Match any group (OR)' },
                                { id: 'AND', label: 'Match all groups (AND)' },
                            ]}
                            value={draft.conditions?.group_operator ?? 'OR'}
                            onChange={(group_operator) =>
                                onChange({
                                    ...draft,
                                    conditions: { ...draft.conditions, group_operator, groups },
                                })
                            }
                        />
                    </div>
                    <div className='space-y-3'>
                        {groups.map((group, groupIndex) => {
                            groupKeys.current[groupIndex] ??= crypto.randomUUID();
                            conditionKeys.current[groupIndex] ??= [];
                            return (
                                <div
                                    className='overflow-hidden rounded-xl border border-border'
                                    key={groupKeys.current[groupIndex]}
                                >
                                    <div className='flex items-center justify-between gap-3 border-b border-border bg-surface-secondary/30 px-3 py-2'>
                                        <SelectField
                                            ariaLabel={`Condition group ${groupIndex + 1}`}
                                            className='min-w-52'
                                            options={[
                                                { id: 'OR', label: 'Match any condition (OR)' },
                                                { id: 'AND', label: 'Match all conditions (AND)' },
                                            ]}
                                            value={group.operator ?? 'OR'}
                                            onChange={(operator) =>
                                                updateGroups(
                                                    groups.map((item, index) =>
                                                        index === groupIndex
                                                            ? { ...item, operator }
                                                            : item
                                                    )
                                                )
                                            }
                                        />
                                        <Button
                                            isIconOnly
                                            aria-label={`Remove condition group ${groupIndex + 1}`}
                                            isDisabled={groups.length === 1}
                                            size='sm'
                                            variant='ghost'
                                            onPress={() =>
                                                updateGroups(
                                                    groups.filter(
                                                        (_, index) => index !== groupIndex
                                                    )
                                                )
                                            }
                                        >
                                            <Trash2 className='h-4 w-4 text-danger' />
                                        </Button>
                                    </div>
                                    <div className='divide-y divide-border'>
                                        {(group.rules ?? []).map((condition, conditionIndex) => {
                                            conditionKeys.current[groupIndex][conditionIndex] ??=
                                                crypto.randomUUID();
                                            const key =
                                                conditionKeys.current[groupIndex][conditionIndex];
                                            const prefixError =
                                                condition.type === 'PATH_PREFIX' &&
                                                (condition.values?.length === 0 ||
                                                    condition.values?.some(
                                                        (value) => !value.startsWith('/')
                                                    ));
                                            return (
                                                <div className='px-3 py-3' key={key}>
                                                    <div className='grid gap-2 md:grid-cols-[175px_minmax(0,1fr)_36px]'>
                                                        <SelectField
                                                            ariaLabel={`Condition ${conditionIndex + 1}`}
                                                            options={Object.entries(ruleLabels).map(
                                                                ([id, label]) => ({ id, label })
                                                            )}
                                                            value={condition.type ?? 'PATH_PREFIX'}
                                                            variant='secondary'
                                                            onChange={(type) => {
                                                                if (type === 'ALL') {
                                                                    updateGroups([
                                                                        {
                                                                            operator: 'OR',
                                                                            rules: [
                                                                                { type: 'ALL' },
                                                                            ],
                                                                        },
                                                                    ]);
                                                                    return;
                                                                }
                                                                updateCondition(
                                                                    groupIndex,
                                                                    conditionIndex,
                                                                    { type, value: '', values: [] }
                                                                );
                                                            }}
                                                        />
                                                        {condition.type === 'ALL' ? (
                                                            <div className='flex items-center rounded-lg bg-surface-secondary/50 px-3 text-sm text-muted'>
                                                                Matches all remaining requests
                                                                (evaluated last)
                                                            </div>
                                                        ) : condition.type === 'PATH_REGEX' ? (
                                                            <Input
                                                                aria-label='Path regular expression'
                                                                placeholder='^/assets/'
                                                                value={condition.value ?? ''}
                                                                variant='secondary'
                                                                onChange={(event) =>
                                                                    updateCondition(
                                                                        groupIndex,
                                                                        conditionIndex,
                                                                        {
                                                                            value: event.target
                                                                                .value,
                                                                        }
                                                                    )
                                                                }
                                                            />
                                                        ) : (
                                                            <Input
                                                                aria-label='Condition values'
                                                                placeholder={
                                                                    condition.type === 'EXTENSION'
                                                                        ? 'css, js, png, woff2'
                                                                        : '/assets/, /images/'
                                                                }
                                                                value={
                                                                    valueDrafts[key] ??
                                                                    (condition.values ?? []).join(
                                                                        ', '
                                                                    )
                                                                }
                                                                variant='secondary'
                                                                onBlur={() =>
                                                                    setValueDrafts((drafts) => ({
                                                                        ...drafts,
                                                                        [key]: (
                                                                            condition.values ?? []
                                                                        ).join(', '),
                                                                    }))
                                                                }
                                                                onChange={(event) => {
                                                                    setValueDrafts((drafts) => ({
                                                                        ...drafts,
                                                                        [key]: event.target.value,
                                                                    }));
                                                                    updateCondition(
                                                                        groupIndex,
                                                                        conditionIndex,
                                                                        {
                                                                            values: splitCommaValues(
                                                                                event.target.value
                                                                            ),
                                                                        }
                                                                    );
                                                                }}
                                                            />
                                                        )}
                                                        <Button
                                                            isIconOnly
                                                            aria-label={`Remove condition ${conditionIndex + 1}`}
                                                            isDisabled={
                                                                (group.rules?.length ?? 0) === 1
                                                            }
                                                            size='sm'
                                                            variant='ghost'
                                                            onPress={() =>
                                                                updateGroups(
                                                                    groups.map((item, index) =>
                                                                        index === groupIndex
                                                                            ? {
                                                                                  ...item,
                                                                                  rules: (
                                                                                      item.rules ??
                                                                                      []
                                                                                  ).filter(
                                                                                      (
                                                                                          _,
                                                                                          current
                                                                                      ) =>
                                                                                          current !==
                                                                                          conditionIndex
                                                                                  ),
                                                                              }
                                                                            : item
                                                                    )
                                                                )
                                                            }
                                                        >
                                                            <Trash2 className='h-4 w-4 text-danger' />
                                                        </Button>
                                                    </div>
                                                    {prefixError && (
                                                        <p className='mt-1.5 text-xs text-danger'>
                                                            Enter comma-separated path prefixes
                                                            starting with /.
                                                        </p>
                                                    )}
                                                </div>
                                            );
                                        })}
                                    </div>
                                    <div className='border-t border-border px-3 py-2'>
                                        <Button
                                            size='sm'
                                            variant='ghost'
                                            onPress={() =>
                                                updateGroups(
                                                    groups.map((item, index) =>
                                                        index === groupIndex
                                                            ? {
                                                                  ...item,
                                                                  rules: [
                                                                      ...(item.rules?.some(
                                                                          (condition) =>
                                                                              condition.type ===
                                                                              'ALL'
                                                                      )
                                                                          ? []
                                                                          : (item.rules ?? [])),
                                                                      {
                                                                          type: 'PATH_PREFIX',
                                                                          values: ['/'],
                                                                      },
                                                                  ],
                                                              }
                                                            : item
                                                    )
                                                )
                                            }
                                        >
                                            <Plus className='mr-1.5 h-3.5 w-3.5' /> Add condition
                                        </Button>
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                    <Button
                        className='mt-3'
                        variant='secondary'
                        onPress={() =>
                            updateGroups([
                                ...(ruleHasAll(draft) ? [] : groups),
                                {
                                    operator: 'OR',
                                    rules: [{ type: 'PATH_PREFIX', values: ['/'] }],
                                },
                            ])
                        }
                    >
                        <Plus className='mr-1.5 h-4 w-4' /> Add condition group
                    </Button>
                    {(!conditionsValid(draft.conditions) || allMustBeLast || duplicateAll) && (
                        <div className='mt-3 rounded-lg border border-danger/20 bg-danger/10 px-4 py-3 text-xs text-danger'>
                            Complete all conditions. &ldquo;All requests&rdquo; cannot be combined
                            with other conditions, and its rule must stay last.
                        </div>
                    )}
                </div>

                <div className='border-t border-border pt-4 mb-4'>
                    <button
                        aria-expanded={keySectionExpanded}
                        className='flex w-full items-center justify-between gap-2 py-1 text-left'
                        type='button'
                        onClick={() => setShowKeySection((open) => !open)}
                    >
                        <span className='flex items-center gap-2 text-sm font-semibold'>
                            <KeyRound className='h-4 w-4 text-muted' />
                            Key template
                            {draft.cache_key && (
                                <span className='rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                                    Custom
                                </span>
                            )}
                        </span>
                        {keySectionExpanded ? (
                            <ChevronDown className='h-4 w-4 text-muted' />
                        ) : (
                            <ChevronRight className='h-4 w-4 text-muted' />
                        )}
                    </button>
                    {keySectionExpanded && (
                        <div className='mt-3'>
                            <RuleKeySection
                                cacheKey={draft.cache_key}
                                onChange={(cache_key) => {
                                    if (!cache_key) {
                                        const { cache_key: _, ...rest } = draft;
                                        onChange(rest);
                                        return;
                                    }
                                    onChange({ ...draft, cache_key });
                                }}
                            />
                        </div>
                    )}
                </div>

                <div className='border-t border-border pt-4'>
                    <button
                        aria-expanded={behaviorSectionExpanded}
                        className='flex w-full items-center justify-between gap-2 py-1 text-left'
                        type='button'
                        onClick={() => setShowBehaviorSection((open) => !open)}
                    >
                        <span className='flex items-center gap-2 text-sm font-semibold'>
                            <SlidersHorizontal className='h-4 w-4 text-muted' />
                            Rule cache behavior
                        </span>
                        {behaviorSectionExpanded ? (
                            <ChevronDown className='h-4 w-4 text-muted' />
                        ) : (
                            <ChevronRight className='h-4 w-4 text-muted' />
                        )}
                    </button>
                    {behaviorSectionExpanded && (
                        <div className='mt-3'>
                            <RuleBehaviorSection
                                clusterDefaults={clusterDefaults}
                                draft={draft}
                                onChange={onChange}
                            />
                        </div>
                    )}
                </div>
            </div>
            <DialogFooter>
                <Button variant='ghost' onPress={onClose}>
                    Cancel
                </Button>
                <Button isDisabled={!valid} onPress={onCommit}>
                    {editingIndex === null ? 'Add rule' : 'Save rule'}
                </Button>
            </DialogFooter>
        </DialogShell>
    );
}

export function SiteCacheRules({
    cache,
    isDirty,
    saving,
    onChange,
    onDiscard,
    onSave,
    title = 'Cache rules',
    emptyTitle = 'No cache rules yet',
    emptyDescription = 'Requests bypass cache unless a rule or cluster global rule matches.',
    saveLabel = 'Save cache rules',
    inheritedNotice,
    inheritedRules,
    inheritedRulesLabel = 'Inherited cluster cache rules (evaluated after site rules)',
    saveDisabled = false,
    validationError,
    clusterDefaults,
}: SiteCacheRulesProps) {
    const rules = cache.rules ?? [];
    const ruleIdsRef = useRef<string[]>([]);
    while (ruleIdsRef.current.length < rules.length) {
        ruleIdsRef.current.push(crypto.randomUUID());
    }
    if (ruleIdsRef.current.length > rules.length) {
        ruleIdsRef.current.length = rules.length;
    }

    const [editingIndex, setEditingIndex] = useState<number | null>(null);
    const {
        value: ruleDraft,
        setValue: setRuleDraft,
        visibility,
        key: dialogKey,
    } = useDialogState<CacheRule>();
    const [searchQuery, setSearchQuery] = useState('');
    const [collapsedKeys, setCollapsedKeys] = useState<Record<string, boolean>>({});
    const [showInherited, setShowInherited] = useState(true);

    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
        useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
    );

    const rulesValid =
        rules.length <= 32 &&
        rules.every(cacheRuleValid) &&
        rules.every((rule, index) => !ruleHasAll(rule) || index === rules.length - 1) &&
        new Set(rules.map((rule) => rule.name?.trim().toLowerCase())).size === rules.length;

    const normalizedQuery = searchQuery.trim().toLowerCase();
    const isFiltering = normalizedQuery.length > 0;

    const visibleRules = useMemo(() => {
        return rules
            .map((rule, index) => ({ rule, index, id: ruleIdsRef.current[index] }))
            .filter(
                ({ rule }) => !isFiltering || ruleSearchableText(rule).includes(normalizedQuery)
            );
    }, [isFiltering, normalizedQuery, rules]);

    const allCollapsed =
        rules.length > 0 && visibleRules.every(({ id }) => Boolean(collapsedKeys[id]));

    const toggleExpandAll = () => {
        if (allCollapsed) {
            setCollapsedKeys({});
        } else {
            const next: Record<string, boolean> = {};
            for (const { id } of visibleRules) next[id] = true;
            setCollapsedKeys(next);
        }
    };

    const handleDragEnd = ({ active, over }: DragEndEvent) => {
        if (!over || active.id === over.id) return;
        const from = ruleIdsRef.current.indexOf(String(active.id));
        const to = ruleIdsRef.current.indexOf(String(over.id));
        if (from < 0 || to < 0) return;
        if (ruleHasAll(rules[from]) || ruleHasAll(rules[to])) return;
        ruleIdsRef.current = arrayMove(ruleIdsRef.current, from, to);
        onChange({ ...cache, rules: normalizeRuleOrder(arrayMove(rules, from, to)) });
    };

    const openNewRule = (template?: (typeof ruleTemplates)[number]) => {
        setEditingIndex(null);
        setRuleDraft(template ? template.build() : newCacheRule(rules.length));
    };

    const openRule = (index: number) => {
        setEditingIndex(index);
        setRuleDraft(cloneRule(rules[index]));
    };

    const duplicateRule = (index: number) => {
        const source = rules[index];
        if (ruleHasAll(source)) return;
        const copy = cloneRule(source);
        copy.name = uniqueCopyName(copy.name ?? 'Cache rule', rules);
        const nextIds = [...ruleIdsRef.current];
        nextIds.splice(index + 1, 0, crypto.randomUUID());
        ruleIdsRef.current = nextIds;
        const nextRules = [...rules];
        nextRules.splice(index + 1, 0, copy);
        onChange({ ...cache, rules: normalizeRuleOrder(nextRules) });
    };

    const removeRule = (index: number) => {
        ruleIdsRef.current = ruleIdsRef.current.filter((_, current) => current !== index);
        onChange({ ...cache, rules: rules.filter((_, current) => current !== index) });
    };

    const commitRule = () => {
        if (!ruleDraft) return;
        let next: CacheRule[];
        if (editingIndex !== null) {
            next = rules.map((rule, index) => (index === editingIndex ? ruleDraft : rule));
        } else if (rules.length > 0 && ruleHasAll(rules[rules.length - 1])) {
            const nextIds = [...ruleIdsRef.current];
            nextIds.splice(nextIds.length - 1, 0, crypto.randomUUID());
            ruleIdsRef.current = nextIds;
            next = [...rules.slice(0, -1), ruleDraft, rules[rules.length - 1]];
        } else {
            ruleIdsRef.current = [...ruleIdsRef.current, crypto.randomUUID()];
            next = [...rules, ruleDraft];
        }
        onChange({ ...cache, rules: normalizeRuleOrder(next) });
        setRuleDraft(null);
    };

    return (
        <>
            <div className='space-y-4'>
                <ContentCard noPadding>
                    <div className='flex flex-col gap-3 border-b border-border px-5 py-4 sm:flex-row sm:items-center sm:justify-between'>
                        <div className='flex min-w-0 items-center gap-3'>
                            <div className='min-w-0'>
                                <h2 className='text-sm font-semibold'>{title}</h2>
                                <p className='mt-0.5 text-xs tabular text-muted'>
                                    {`${rules.length} ordered ${rules.length === 1 ? 'rule' : 'rules'} · Evaluated top to bottom (first match wins)`}
                                </p>
                            </div>
                        </div>
                        <Button size='sm' variant='secondary' onPress={() => openNewRule()}>
                            <Plus className='h-4 w-4' />
                            Add rule
                        </Button>
                    </div>

                    {inheritedNotice}

                    <div className='space-y-4 p-5'>
                        {rules.length > 0 && (
                            <div className='flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between'>
                                <div className='relative min-w-0 flex-1 sm:max-w-sm'>
                                    <Search
                                        aria-hidden='true'
                                        className='pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted'
                                    />
                                    <Input
                                        fullWidth
                                        aria-label='Filter cache rules'
                                        className='pl-9 pr-8'
                                        placeholder='Filter rules by name, path, extension, key…'
                                        value={searchQuery}
                                        variant='secondary'
                                        onChange={(event) => setSearchQuery(event.target.value)}
                                    />
                                    {searchQuery && (
                                        <button
                                            aria-label='Clear search'
                                            className='absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted hover:text-foreground'
                                            type='button'
                                            onClick={() => setSearchQuery('')}
                                        >
                                            <X className='h-3.5 w-3.5' />
                                        </button>
                                    )}
                                </div>
                                <Button size='sm' variant='ghost' onPress={toggleExpandAll}>
                                    {allCollapsed ? (
                                        <>
                                            <ChevronsUpDown className='h-4 w-4' />
                                            Expand all
                                        </>
                                    ) : (
                                        <>
                                            <ChevronsDownUp className='h-4 w-4' />
                                            Collapse all
                                        </>
                                    )}
                                </Button>
                            </div>
                        )}

                        <DndContext
                            collisionDetection={closestCenter}
                            sensors={sensors}
                            onDragEnd={handleDragEnd}
                        >
                            <SortableContext
                                items={visibleRules.map((item) => item.id)}
                                strategy={verticalListSortingStrategy}
                            >
                                <div className='space-y-3'>
                                    {rules.length === 0 ? (
                                        <div className='flex flex-col items-center gap-3 rounded-xl border border-dashed border-border px-5 py-9 text-center'>
                                            <div>
                                                <div className='text-sm font-medium'>
                                                    {emptyTitle}
                                                </div>
                                                <div className='mt-1 text-xs text-muted'>
                                                    {emptyDescription}
                                                </div>
                                            </div>
                                            <div className='flex flex-wrap justify-center gap-2'>
                                                <Button
                                                    size='sm'
                                                    variant='secondary'
                                                    onPress={() => openNewRule()}
                                                >
                                                    <Plus className='h-4 w-4' />
                                                    Create first rule
                                                </Button>
                                                <Button
                                                    size='sm'
                                                    variant='ghost'
                                                    onPress={() => openNewRule(ruleTemplates[0])}
                                                >
                                                    Start with Static assets
                                                </Button>
                                            </div>
                                        </div>
                                    ) : visibleRules.length === 0 ? (
                                        <div className='flex flex-col items-center gap-2 rounded-xl border border-dashed border-border px-5 py-8 text-center'>
                                            <p className='text-sm text-muted'>
                                                No cache rules match &ldquo;{searchQuery}&rdquo;.
                                            </p>
                                            <Button
                                                size='sm'
                                                variant='ghost'
                                                onPress={() => setSearchQuery('')}
                                            >
                                                Clear filter
                                            </Button>
                                        </div>
                                    ) : (
                                        visibleRules.map(({ rule, index, id }) => (
                                            <CacheRuleCard
                                                canReorder={!isFiltering}
                                                expanded={isFiltering || !collapsedKeys[id]}
                                                key={id}
                                                orderIndex={index}
                                                rule={rule}
                                                sortableId={id}
                                                onDuplicate={() => duplicateRule(index)}
                                                onEdit={() => openRule(index)}
                                                onRemove={() => removeRule(index)}
                                                onToggleExpanded={() =>
                                                    setCollapsedKeys((current) => ({
                                                        ...current,
                                                        [id]: !current[id],
                                                    }))
                                                }
                                            />
                                        ))
                                    )}
                                </div>
                            </SortableContext>
                        </DndContext>

                        {!rulesValid && (
                            <div className='rounded-lg border border-danger/20 bg-danger/10 px-4 py-3 text-xs text-danger'>
                                Fix invalid or duplicate rules before saving. An &ldquo;All
                                requests&rdquo; rule must stay at the bottom of the list.
                            </div>
                        )}
                    </div>

                    {inheritedRules && inheritedRules.length > 0 && (
                        <div className='border-t border-border bg-surface-secondary/15 px-5 py-4'>
                            <button
                                aria-expanded={showInherited}
                                className='flex w-full items-center justify-between gap-2 text-left'
                                type='button'
                                onClick={() => setShowInherited((open) => !open)}
                            >
                                <span className='flex items-center gap-2 text-xs font-semibold text-muted'>
                                    <Globe2 className='h-3.5 w-3.5' />
                                    {inheritedRulesLabel} ({inheritedRules.length})
                                </span>
                                {showInherited ? (
                                    <ChevronDown className='h-4 w-4 text-muted' />
                                ) : (
                                    <ChevronRight className='h-4 w-4 text-muted' />
                                )}
                            </button>
                            {showInherited && (
                                <div className='mt-3 space-y-2.5'>
                                    {keyedBySignature(
                                        inheritedRules,
                                        (rule) => rule.name ?? JSON.stringify(rule)
                                    ).map(({ item: rule, key }, index) => (
                                        <CacheRuleCard
                                            canReorder={false}
                                            expanded={!collapsedKeys[key]}
                                            key={key}
                                            orderIndex={index}
                                            readOnly
                                            rule={rule}
                                            sortableId={key}
                                            onToggleExpanded={() =>
                                                setCollapsedKeys((current) => ({
                                                    ...current,
                                                    [key]: !current[key],
                                                }))
                                            }
                                        />
                                    ))}
                                </div>
                            )}
                        </div>
                    )}
                </ContentCard>

                <SettingsActionBar
                    error={validationError}
                    isDirty={isDirty}
                    isDiscardDisabled={saving}
                    onDiscard={onDiscard}
                >
                    <Button isDisabled={saving || !rulesValid || saveDisabled} onPress={onSave}>
                        <Save className='h-4 w-4' />
                        {saving ? 'Saving…' : saveLabel}
                    </Button>
                </SettingsActionBar>
            </div>

            <RuleDialog
                key={dialogKey}
                visibility={visibility}
                clusterDefaults={clusterDefaults}
                draft={ruleDraft}
                editingIndex={editingIndex}
                existingRules={rules}
                onChange={setRuleDraft}
                onClose={() => setRuleDraft(null)}
                onCommit={commitRule}
            />
        </>
    );
}
