import type { ReactNode } from 'react';
import type {
    SecurityPolicy,
    WAFAction,
    WAFCondition,
    WAFConditionGroup,
    WAFConditions,
    WAFDSLRenderResponse,
    WAFDSLRequest,
    WAFDSLValidationResponse,
    WAFResponse,
    WAFRule,
    WAFRuleSet,
} from '@/api';
import type { WAFDSLEditRequest } from '@/components/WAFDSLEditorDialog.tsx';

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
import { Button, Input, Tabs, TextArea, Tooltip } from '@heroui/react';
import {
    Braces,
    Check,
    ChevronDown,
    ChevronRight,
    ChevronsDownUp,
    ChevronsUpDown,
    Copy,
    GripVertical,
    Pencil,
    Plus,
    Save,
    Search,
    ShieldCheck,
    SlidersHorizontal,
    Trash2,
    X,
} from 'lucide-react';
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';

import { ByteSizeInput } from '@/components/ByteSizeInput.tsx';
import { ContentCard } from '@/components/ContentCard.tsx';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { FormField } from '@/components/FormField.tsx';
import { SelectField } from '@/components/SelectField.tsx';
import { SettingsActionBar } from '@/components/SettingsActionBar.tsx';
import { ToggleSwitch } from '@/components/ToggleSwitch.tsx';
import { useDialogState } from '@/hooks/useDialogState.ts';

const WAFDSLEditorDialog = lazy(() =>
    import('@/components/WAFDSLEditorDialog.tsx').then((module) => ({
        default: module.WAFDSLEditorDialog,
    }))
);

const DEFAULT_BODY_INSPECT_LIMIT = 65_536;
const MAX_BODY_INSPECT_LIMIT = 67_108_864;
const MAX_GROUPS_PER_RULE = 16;
const MAX_CONDITIONS_PER_GROUP = 16;
const TAG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

const fields = [
    ['METHOD', 'Method', 'http.request.method'],
    ['HOST', 'Host', 'http.host'],
    ['PATH', 'Decoded path', 'http.request.uri.path'],
    ['RAW_QUERY', 'Raw query', 'http.request.uri.query'],
    ['QUERY', 'Query parameter', 'http.request.uri.query'],
    ['QUERY_VALUES', 'All decoded query values', 'http.request.uri.query.values'],
    ['REQUEST_TARGET', 'Request target (raw & normalized)', 'http.request.target'],
    ['HEADER', 'Header', 'http.request.headers'],
    ['COOKIE', 'Cookie', 'http.request.cookies'],
    ['BODY', 'Request body', 'http.request.body.raw'],
    ['CLIENT_IP', 'Client IP', 'ip.src'],
    ['COUNTRY', 'Country', 'ip.src.country'],
    ['REGION', 'Region', 'ip.src.region_code'],
    ['USER_AGENT', 'User agent', 'http.user_agent'],
] as const;

const operators = [
    ['EQUALS', 'Equals', 'eq', '='],
    ['CONTAINS', 'Contains', 'contains', 'contains'],
    ['PREFIX', 'Starts with', 'starts_with', 'starts with'],
    ['SUFFIX', 'Ends with', 'ends_with', 'ends with'],
    ['REGEX', 'Regular expression', 'matches', 'matches'],
    ['IN', 'In list', 'in', 'in'],
    ['CIDR', 'In CIDR list', 'in', 'in CIDR'],
    ['EXISTS', 'Exists', 'exists', 'exists'],
] as const;

const actions: { id: WAFAction['type']; label: string; description: string }[] = [
    {
        id: 'SHOW_PAGE',
        label: 'Show block page',
        description: 'Stop the request and serve a default or custom response body.',
    },
    {
        id: 'BLOCK',
        label: 'Block',
        description: 'Stop the request immediately with an HTTP status code and empty body.',
    },
    {
        id: 'CAPTCHA',
        label: 'CAPTCHA',
        description: 'Challenge the visitor before allowing the request through.',
    },
    {
        id: 'REDIRECT',
        label: 'Redirect',
        description: 'Redirect the visitor to another URL or path.',
    },
    {
        id: 'ALLOW',
        label: 'Allow',
        description: 'Bypass remaining WAF rules and forward the request immediately.',
    },
    {
        id: 'TAG',
        label: 'Tag',
        description: 'Attach a tag header to the request and keep evaluating rules.',
    },
    {
        id: 'MONITOR',
        label: 'Monitor',
        description: 'Record the match in security logs without interrupting the request.',
    },
];

const rateKeyLabels: Record<string, string> = {
    CLIENT_IP_PATH: 'Client IP + path',
    CLIENT_IP: 'Client IP',
    PATH: 'Path',
    GLOBAL: 'Entire site',
    HEADER: 'Header',
    COOKIE: 'Cookie',
};

const statusPresets = [403, 429, 451, 400];

const redirectStatusOptions = [
    { id: '301', label: '301 Moved Permanently' },
    { id: '302', label: '302 Found' },
    { id: '303', label: '303 See Other' },
    { id: '307', label: '307 Temporary Redirect' },
    { id: '308', label: '308 Permanent Redirect' },
];

function formatBytes(bytes: number) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    if (bytes >= 1024 ** 2 && bytes % 1024 ** 2 === 0) return `${bytes / 1024 ** 2} MB`;
    if (bytes >= 1024 && bytes % 1024 === 0) return `${bytes / 1024} KB`;
    if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${bytes} B`;
}

function fieldNamePlaceholder(field: string) {
    switch (field) {
        case 'HEADER':
            return 'e.g. X-Forwarded-For';
        case 'COOKIE':
            return 'e.g. session_id';
        case 'QUERY':
            return 'e.g. token';
        default:
            return 'Field name';
    }
}

function valuePlaceholder(field: string, operator: string) {
    if (operator === 'CIDR') return '192.0.2.0/24, 2001:db8::/32';
    if (operator === 'IN') {
        switch (field) {
            case 'METHOD':
                return 'GET, HEAD, OPTIONS';
            case 'COUNTRY':
                return 'US, GB, DE';
            case 'PATH':
                return '/login, /register';
            default:
                return 'value1, value2';
        }
    }
    if (operator === 'REGEX') return '(?i)(?:<script\\b|union\\s+select)';
    switch (field) {
        case 'METHOD':
            return 'POST';
        case 'HOST':
            return 'api.example.com';
        case 'PATH':
            return '/admin';
        case 'CLIENT_IP':
            return '203.0.113.10';
        case 'COUNTRY':
            return 'US';
        case 'REGION':
            return 'US-CA';
        case 'USER_AGENT':
            return 'curl/';
        default:
            return 'Match value';
    }
}

function newAction(status = 403): WAFAction {
    return { type: 'SHOW_PAGE', status_code: status, response: { type: 'DEFAULT' } };
}

function newCondition(): WAFCondition {
    return { id: crypto.randomUUID(), field: 'PATH', operator: 'PREFIX', value: '/' };
}

function newConditionGroup(): WAFConditionGroup {
    return { id: crypto.randomUUID(), operator: 'AND', conditions: [newCondition()] };
}

function newConditions(): WAFConditions {
    return { operator: 'AND', groups: [newConditionGroup()] };
}

function newRule(): WAFRule {
    return {
        id: crypto.randomUUID(),
        name: 'New request rule',
        enabled: true,
        type: 'MATCH',
        conditions: newConditions(),
        action: newAction(),
    };
}

function cloneRuleWithNewIDs(rule: WAFRule): WAFRule {
    const copy = structuredClone(rule);
    copy.id = crypto.randomUUID();
    const baseName = copy.name.replace(/ \(copy\)$/, '');
    copy.name = `${baseName} (copy)`.slice(0, 128);
    copy.conditions = {
        ...copy.conditions,
        groups: copy.conditions.groups.map((group) => ({
            ...group,
            id: crypto.randomUUID(),
            conditions: group.conditions.map((condition) => ({
                ...condition,
                id: crypto.randomUUID(),
            })),
        })),
    };
    return copy;
}

function newRuleSet(): WAFRuleSet {
    return { id: crypto.randomUUID(), name: 'Custom rule set', enabled: true, rules: [] };
}

function splitListValues(raw: string) {
    return raw
        .split(/[\n,]/)
        .map((item) => item.trim())
        .filter(Boolean);
}

function editableCondition(condition: WAFCondition): WAFCondition {
    return condition.operator === 'NOT_EQUALS'
        ? { ...condition, operator: 'EQUALS', negate: !condition.negate }
        : condition;
}

function createRuleDraft(rule: WAFRule) {
    const draft = structuredClone(rule);
    for (const group of draft.conditions.groups) {
        group.conditions = group.conditions.map(editableCondition);
    }
    return draft;
}

function conditionSummary(source: WAFCondition) {
    const condition = editableCondition(source);
    const field = fields.find(([id]) => id === condition.field)?.[1] ?? condition.field;
    const operator = operators.find(([id]) => id === condition.operator)?.[3] ?? condition.operator;
    const target = condition.field_name ? `${field} "${condition.field_name}"` : field;
    const value =
        condition.operator === 'EXISTS'
            ? ''
            : condition.operator === 'IN' || condition.operator === 'CIDR'
              ? `{${(condition.values ?? []).join(', ')}}`
              : condition.value
                ? `"${condition.value}"`
                : '';
    return `${condition.negate ? 'NOT ' : ''}${target} ${operator}${value ? ` ${value}` : ''}`;
}

function conditionPreviewDSL(condition: WAFCondition) {
    const entry = fields.find(([id]) => id === condition.field);
    const baseField = entry?.[2] ?? condition.field.toLowerCase();
    const target = condition.field_name
        ? `${baseField}[${JSON.stringify(condition.field_name)}]`
        : baseField;
    const op = operators.find(([id]) => id === condition.operator)?.[2] ?? condition.operator;
    let body = `${condition.negate ? 'not ' : ''}${target} ${op}`;
    if (condition.operator === 'IN') {
        body += ` {${(condition.values ?? []).map((v) => JSON.stringify(v)).join(', ')}}`;
    } else if (condition.operator === 'CIDR') {
        body += ` {${(condition.values ?? []).join(', ')}}`;
    } else if (condition.operator !== 'EXISTS') {
        body += ` ${JSON.stringify(condition.value ?? '')}`;
    }
    if (
        condition.case_sensitive &&
        condition.operator !== 'EXISTS' &&
        condition.operator !== 'CIDR'
    ) {
        body += ' case_sensitive';
    }
    return body;
}

function conditionsPreviewDSL(conditions: WAFConditions) {
    if (conditions.groups.length === 0) return '';
    const outer = ` ${conditions.operator.toLowerCase()} `;
    return conditions.groups
        .map((group) => {
            const inner = ` ${group.operator.toLowerCase()} `;
            return `(${group.conditions.map(conditionPreviewDSL).join(inner)})`;
        })
        .join(outer);
}

function groupSummary(group: WAFConditionGroup) {
    if (group.conditions.length === 0) return 'No conditions';
    const joiner = ` ${group.operator} `;
    return group.conditions.map(conditionSummary).join(joiner);
}

function ruleConditionsSummary(rule: WAFRule) {
    if (rule.conditions.groups.length === 0) {
        return rule.type === 'RATE_LIMIT' ? 'Applies to every request' : 'No condition groups';
    }
    if (rule.conditions.groups.length === 1) {
        return groupSummary(rule.conditions.groups[0]);
    }
    return rule.conditions.groups
        .map((group) => `(${groupSummary(group)})`)
        .join(` ${rule.conditions.operator} `);
}

function ruleRateSummary(rule: WAFRule) {
    const keyLabel =
        rule.key === 'HEADER' || rule.key === 'COOKIE'
            ? `${rateKeyLabels[rule.key] ?? rule.key} "${rule.key_name || '?'}"`
            : (rateKeyLabels[rule.key ?? 'CLIENT_IP_PATH'] ?? rule.key ?? 'Client IP + path');
    const backend = rule.backend === 'REDIS' ? 'Redis' : 'Local';
    const burstText = rule.burst ? ` · burst +${rule.burst}` : '';
    return `${rule.requests ?? 60} req / ${rule.window_seconds ?? 60}s${burstText} · ${keyLabel} · ${backend}`;
}

function actionBadgeMeta(rule: WAFRule): { label: string; className: string } {
    const status = rule.action.status_code ?? (rule.type === 'RATE_LIMIT' ? 429 : 403);
    switch (rule.action.type) {
        case 'SHOW_PAGE':
            return {
                label: `Block page · ${status}`,
                className: 'bg-danger/12 text-danger border-danger/20',
            };
        case 'BLOCK':
            return {
                label: `Block · ${status}`,
                className: 'bg-danger/12 text-danger border-danger/20',
            };
        case 'CAPTCHA':
            return {
                label: 'CAPTCHA',
                className: 'bg-warning/15 text-warning border-warning/25',
            };
        case 'REDIRECT':
            return {
                label: `Redirect · ${rule.action.redirect_status ?? 302}`,
                className: 'bg-accent/12 text-accent border-accent/25',
            };
        case 'ALLOW':
            return {
                label: 'Allow',
                className: 'bg-success/15 text-success border-success/25',
            };
        case 'TAG':
            return {
                label: rule.action.tag ? `Tag · ${rule.action.tag}` : 'Tag',
                className: 'bg-surface-secondary text-foreground border-border',
            };
        case 'MONITOR':
            return {
                label: 'Monitor',
                className: 'bg-surface-secondary text-muted border-border',
            };
    }
}

function conditionValidationError(condition: WAFCondition): string | null {
    if (!condition.field || !condition.operator) return 'Select a request field and operator.';
    if (['QUERY', 'HEADER', 'COOKIE'].includes(condition.field) && !condition.field_name?.trim()) {
        return `Enter a field name for ${condition.field.toLowerCase()}.`;
    }
    if (condition.operator === 'CIDR' && condition.field !== 'CLIENT_IP') {
        return 'CIDR matching is only supported for Client IP.';
    }
    if (condition.operator === 'EXISTS') return null;
    if (condition.operator === 'IN' || condition.operator === 'CIDR') {
        if (!condition.values?.length) {
            return condition.operator === 'CIDR'
                ? 'Enter at least one CIDR prefix.'
                : 'Enter at least one list value.';
        }
        return null;
    }
    if (!condition.value?.trim()) return 'Enter a match value for every condition.';
    return null;
}

function isValidRedirectURL(value: string) {
    const trimmed = value.trim();
    if (!trimmed || /[\r\n]/.test(trimmed)) return false;
    if (trimmed.startsWith('/')) return true;
    try {
        const parsed = new URL(trimmed);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
        return false;
    }
}

function actionValidationError(rule: WAFRule): string | null {
    const { action } = rule;
    if (!action.type) return 'Select an action.';
    if (action.type === 'SHOW_PAGE' || action.type === 'BLOCK') {
        const status = action.status_code ?? (rule.type === 'RATE_LIMIT' ? 429 : 403);
        if (!Number.isInteger(status) || status < 400 || status > 599) {
            return 'HTTP status must be between 400 and 599.';
        }
        if (action.type === 'SHOW_PAGE') {
            const response = action.response ?? { type: 'DEFAULT' };
            if (response.type === 'HTML' || response.type === 'TEXT') {
                if (!response.body?.trim()) return `Enter a ${response.type} response body.`;
            }
            if (response.type === 'JSON') {
                if (!response.body?.trim()) return 'Enter a JSON response body.';
                try {
                    JSON.parse(response.body);
                } catch {
                    return 'Response body must contain valid JSON.';
                }
            }
        }
    }
    if (action.type === 'REDIRECT') {
        if (!isValidRedirectURL(action.redirect_url ?? '')) {
            return 'Redirect destination must be an http(s) URL or an absolute path starting with /.';
        }
    }
    if (action.type === 'TAG') {
        if (!TAG_PATTERN.test((action.tag ?? '').trim())) {
            return 'Edge tag must be 1–64 safe characters (letters, digits, ., _, :, -).';
        }
    }
    return null;
}

function ruleValidationError(rule: WAFRule): string | null {
    if (!rule.id.trim() || !rule.name.trim()) return 'Enter a rule name.';
    if (rule.name.trim().length > 128) return 'Rule name cannot exceed 128 characters.';
    if (rule.type === 'RATE_LIMIT') {
        if (!rule.key) return 'Select a rate limit counter key.';
        if ((rule.key === 'HEADER' || rule.key === 'COOKIE') && !rule.key_name?.trim()) {
            return `Enter a ${rule.key.toLowerCase()} name for the counter key.`;
        }
        if (!rule.backend) return 'Select a rate limit storage backend.';
        const requests = rule.requests ?? 0;
        const windowSeconds = rule.window_seconds ?? 0;
        const burst = rule.burst ?? -1;
        if (!Number.isInteger(requests) || requests < 1 || requests > 1_000_000) {
            return 'Requests must be between 1 and 1,000,000.';
        }
        if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 3600) {
            return 'Window must be between 1 and 3,600 seconds.';
        }
        if (!Number.isInteger(burst) || burst < 0 || burst > requests * 10) {
            return `Burst must be between 0 and ${requests * 10}.`;
        }
    }
    if (rule.type === 'MATCH' && rule.conditions.groups.length === 0) {
        return 'Add at least one condition group.';
    }
    for (const group of rule.conditions.groups) {
        if (group.conditions.length === 0)
            return 'Each condition group needs at least one condition.';
        for (const condition of group.conditions) {
            const err = conditionValidationError(condition);
            if (err) return err;
        }
    }
    return actionValidationError(rule);
}

function ruleValid(rule: WAFRule) {
    return ruleValidationError(rule) === null;
}

function NumericInput({
    label,
    value,
    min,
    max,
    onChange,
}: {
    label: string;
    value: number;
    min: number;
    max: number;
    onChange: (value: number) => void;
}) {
    return (
        <div className='flex flex-col gap-1.5 text-sm font-medium'>
            <span>{label}</span>
            <Input
                fullWidth
                aria-label={label}
                className='tabular'
                max={max}
                min={min}
                type='number'
                value={Number.isFinite(value) ? String(value) : ''}
                variant='secondary'
                onChange={(event) => onChange(Number(event.target.value))}
            />
        </div>
    );
}

function ListValuesInput({
    ariaLabel,
    placeholder,
    values,
    onChange,
}: {
    ariaLabel: string;
    placeholder: string;
    values: string[];
    onChange: (values: string[]) => void;
}) {
    const [draft, setDraft] = useState(values.join(', '));
    const serialized = values.join(', ');

    useEffect(() => {
        if (splitListValues(draft).join(', ') !== serialized) {
            setDraft(serialized);
        }
    }, [serialized, draft]);

    return (
        <div className='relative w-full'>
            <Input
                fullWidth
                aria-label={ariaLabel}
                className='pr-10 font-mono text-xs'
                placeholder={placeholder}
                spellCheck={false}
                value={draft}
                variant='secondary'
                onBlur={() => setDraft(splitListValues(draft).join(', '))}
                onChange={(event) => {
                    const next = event.target.value;
                    setDraft(next);
                    onChange(splitListValues(next));
                }}
            />
            {values.length > 0 && (
                <span className='pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 rounded bg-surface px-1.5 py-0.5 text-[10px] font-medium tabular text-muted'>
                    {values.length}
                </span>
            )}
        </div>
    );
}

function ResponseEditor({
    response,
    onChange,
}: {
    response: WAFResponse;
    onChange: (response: WAFResponse) => void;
}) {
    const jsonError = useMemo(() => {
        if (response.type !== 'JSON' || !response.body?.trim()) return '';
        try {
            JSON.parse(response.body);
            return '';
        } catch {
            return 'Enter valid JSON.';
        }
    }, [response.type, response.body]);

    return (
        <div className='grid gap-3 md:grid-cols-[220px_minmax(0,1fr)]'>
            <SelectField
                fullWidth
                label='Response content'
                options={[
                    { id: 'DEFAULT', label: 'Default WAF page' },
                    { id: 'HTML', label: 'Custom HTML' },
                    { id: 'TEXT', label: 'Plain text' },
                    { id: 'JSON', label: 'JSON' },
                ]}
                value={response.type}
                variant='secondary'
                onChange={(type) =>
                    onChange({
                        type: type as WAFResponse['type'],
                        body: type === 'DEFAULT' ? undefined : response.body,
                    })
                }
            />
            {response.type !== 'DEFAULT' && (
                <div className='flex flex-col gap-1.5 text-sm font-medium'>
                    <span>Response body</span>
                    <textarea
                        aria-label='Response body'
                        className='min-h-24 resize-y rounded-lg border border-border bg-surface-secondary px-3 py-2 font-mono text-xs text-foreground outline-none focus:border-accent'
                        placeholder={
                            response.type === 'JSON'
                                ? '{"error": "blocked"}'
                                : response.type === 'HTML'
                                  ? '<h1>Access denied</h1>'
                                  : 'Access denied'
                        }
                        spellCheck={false}
                        value={response.body ?? ''}
                        onChange={(event) => onChange({ ...response, body: event.target.value })}
                    />
                    {jsonError && <span className='text-xs text-danger'>{jsonError}</span>}
                </div>
            )}
        </div>
    );
}

function ActionEditor({ rule, onChange }: { rule: WAFRule; onChange: (rule: WAFRule) => void }) {
    const action = rule.action;
    const selectedMeta = actions.find((item) => item.id === action.type);
    const update = (next: Partial<WAFAction>) =>
        onChange({ ...rule, action: { ...action, ...next } });
    const currentStatus = action.status_code ?? (rule.type === 'RATE_LIMIT' ? 429 : 403);

    return (
        <div className='space-y-4'>
            <div className='space-y-1.5'>
                <SelectField
                    fullWidth
                    label='Action to take'
                    options={actions.map(({ id, label }) => ({ id, label }))}
                    value={action.type}
                    variant='secondary'
                    onChange={(type) => {
                        const nextType = type as WAFAction['type'];
                        const patch: Partial<WAFAction> = { type: nextType };
                        if (
                            (nextType === 'SHOW_PAGE' || nextType === 'BLOCK') &&
                            !action.status_code
                        ) {
                            patch.status_code = rule.type === 'RATE_LIMIT' ? 429 : 403;
                        }
                        if (nextType === 'SHOW_PAGE' && !action.response) {
                            patch.response = { type: 'DEFAULT' };
                        }
                        if (nextType === 'REDIRECT' && !action.redirect_status) {
                            patch.redirect_status = 302;
                        }
                        update(patch);
                    }}
                />
                {selectedMeta && <p className='text-xs text-muted'>{selectedMeta.description}</p>}
            </div>
            {(action.type === 'SHOW_PAGE' || action.type === 'BLOCK') && (
                <div className='space-y-3 rounded-lg border border-border bg-surface-secondary/25 p-3.5'>
                    <div className='flex flex-col gap-3 sm:flex-row sm:items-end'>
                        <div className='w-full sm:w-44'>
                            <NumericInput
                                label='HTTP status'
                                max={599}
                                min={400}
                                value={currentStatus}
                                onChange={(status_code) => update({ status_code })}
                            />
                        </div>
                        <div className='flex flex-wrap items-center gap-1.5 pb-1'>
                            <span className='mr-1 text-xs text-muted'>Presets:</span>
                            {statusPresets.map((preset) => (
                                <button
                                    key={preset}
                                    className={`rounded-md border px-2 py-1 font-mono text-xs tabular transition-colors ${
                                        currentStatus === preset
                                            ? 'border-accent bg-accent/15 font-semibold text-accent'
                                            : 'border-border bg-surface text-muted hover:text-foreground'
                                    }`}
                                    type='button'
                                    onClick={() => update({ status_code: preset })}
                                >
                                    {preset}
                                </button>
                            ))}
                        </div>
                    </div>
                    {action.type === 'SHOW_PAGE' && (
                        <ResponseEditor
                            response={action.response ?? { type: 'DEFAULT' }}
                            onChange={(response) => update({ response })}
                        />
                    )}
                </div>
            )}
            {action.type === 'REDIRECT' && (
                <div className='grid gap-3 rounded-lg border border-border bg-surface-secondary/25 p-3.5 md:grid-cols-[minmax(0,1fr)_240px]'>
                    <div className='flex flex-col gap-1.5 text-sm font-medium'>
                        <span>Destination</span>
                        <Input
                            fullWidth
                            aria-label='Destination'
                            placeholder='/login or https://example.com/blocked'
                            value={action.redirect_url ?? ''}
                            variant='secondary'
                            onChange={(event) => update({ redirect_url: event.target.value })}
                        />
                    </div>
                    <SelectField
                        fullWidth
                        label='Redirect status'
                        options={redirectStatusOptions}
                        value={String(action.redirect_status ?? 302)}
                        variant='secondary'
                        onChange={(status) => update({ redirect_status: Number(status) })}
                    />
                </div>
            )}
            {action.type === 'TAG' && (
                <div className='flex flex-col gap-1.5 rounded-lg border border-border bg-surface-secondary/25 p-3.5 text-sm font-medium'>
                    <span>Edge tag</span>
                    <Input
                        fullWidth
                        aria-label='Edge tag'
                        className='font-mono text-xs'
                        maxLength={64}
                        placeholder='risk.high'
                        value={action.tag ?? ''}
                        variant='secondary'
                        onChange={(event) => update({ tag: event.target.value })}
                    />
                    <span className='text-xs font-normal text-muted'>
                        1–64 characters: letters, numbers, and . _ : -
                    </span>
                </div>
            )}
        </div>
    );
}

function SortableInlineConditionRow({
    condition,
    index,
    canRemove,
    onChange,
    onRemove,
}: {
    condition: WAFCondition;
    index: number;
    canRemove: boolean;
    onChange: (condition: WAFCondition) => void;
    onRemove: () => void;
}) {
    const sortable = useSortable({ id: condition.id });
    const namedField = ['QUERY', 'HEADER', 'COOKIE'].includes(condition.field);
    const listOperator = condition.operator === 'IN' || condition.operator === 'CIDR';
    const supportsCaseSensitive = condition.operator !== 'EXISTS' && condition.operator !== 'CIDR';
    const useMultiline =
        condition.operator === 'REGEX' ||
        Boolean(condition.value && (condition.value.includes('\n') || condition.value.length > 90));

    const handleFieldChange = (field: string) => {
        const nextOperator =
            condition.operator === 'CIDR' && field !== 'CLIENT_IP' ? 'EQUALS' : condition.operator;
        onChange({
            ...condition,
            field,
            operator: nextOperator,
            field_name: ['QUERY', 'HEADER', 'COOKIE'].includes(field)
                ? condition.field_name
                : undefined,
        });
    };

    const handleOperatorChange = (operator: string) => {
        const wasList = condition.operator === 'IN' || condition.operator === 'CIDR';
        const isList = operator === 'IN' || operator === 'CIDR';
        if (operator === 'EXISTS') {
            onChange({
                ...condition,
                operator,
                value: undefined,
                values: undefined,
                case_sensitive: false,
            });
            return;
        }
        if (isList && !wasList) {
            const seeded = condition.value?.trim() ? splitListValues(condition.value) : [];
            onChange({
                ...condition,
                operator,
                value: undefined,
                values: condition.values?.length ? condition.values : seeded,
                case_sensitive: operator === 'CIDR' ? false : condition.case_sensitive,
            });
            return;
        }
        if (!isList && wasList) {
            onChange({
                ...condition,
                operator,
                value: condition.value || condition.values?.[0] || '',
                values: undefined,
            });
            return;
        }
        onChange({ ...condition, operator });
    };

    return (
        <div
            ref={sortable.setNodeRef}
            style={{
                transform: CSS.Transform.toString(sortable.transform),
                transition: sortable.transition,
            }}
            className='flex items-start gap-2.5 bg-surface px-3.5 py-3'
        >
            <button
                {...sortable.attributes}
                {...sortable.listeners}
                aria-label={`Reorder condition ${index + 1}`}
                className='mt-1 shrink-0 cursor-grab rounded-md p-1.5 text-muted hover:bg-surface-secondary hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent'
                type='button'
            >
                <GripVertical className='h-4 w-4' />
            </button>
            <div className='min-w-0 flex-1 space-y-2'>
                <div className='flex flex-wrap items-center gap-2 sm:flex-nowrap'>
                    <div
                        className={`grid min-w-0 flex-1 gap-2 ${
                            namedField ? 'sm:grid-cols-3' : 'sm:grid-cols-2'
                        }`}
                    >
                        <SelectField
                            fullWidth
                            ariaLabel={`Condition ${index + 1} request field`}
                            className='min-w-0'
                            options={fields.map(([id, label]) => ({ id, label }))}
                            value={condition.field}
                            variant='secondary'
                            onChange={handleFieldChange}
                        />
                        {namedField && (
                            <Input
                                fullWidth
                                aria-label={`Condition ${index + 1} field name`}
                                className='font-mono text-xs'
                                placeholder={fieldNamePlaceholder(condition.field)}
                                spellCheck={false}
                                value={condition.field_name ?? ''}
                                variant='secondary'
                                onChange={(event) =>
                                    onChange({ ...condition, field_name: event.target.value })
                                }
                            />
                        )}
                        <SelectField
                            fullWidth
                            ariaLabel={`Condition ${index + 1} operator`}
                            className='min-w-0'
                            options={operators
                                .filter(([id]) => id !== 'CIDR' || condition.field === 'CLIENT_IP')
                                .map(([id, label]) => ({ id, label }))}
                            value={condition.operator}
                            variant='secondary'
                            onChange={handleOperatorChange}
                        />
                    </div>
                    <div className='flex shrink-0 items-center gap-1.5'>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <button
                                    aria-label={`Negate condition ${index + 1}`}
                                    aria-pressed={Boolean(condition.negate)}
                                    className={`h-9 rounded-full border px-3 font-mono text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                                        condition.negate
                                            ? 'border-warning/50 bg-warning/15 text-warning'
                                            : 'border-border bg-surface-secondary/50 text-muted hover:text-foreground'
                                    }`}
                                    type='button'
                                    onClick={() =>
                                        onChange({ ...condition, negate: !condition.negate })
                                    }
                                >
                                    NOT
                                </button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>
                                {condition.negate
                                    ? 'Negated: matches when condition is false'
                                    : 'Negate condition result'}
                            </Tooltip.Content>
                        </Tooltip>
                        {supportsCaseSensitive && (
                            <Tooltip>
                                <Tooltip.Trigger>
                                    <button
                                        aria-label={`Case sensitive condition ${index + 1}`}
                                        aria-pressed={Boolean(condition.case_sensitive)}
                                        className={`h-9 rounded-full border px-3 font-mono text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                                            condition.case_sensitive
                                                ? 'border-accent/50 bg-accent/15 text-accent'
                                                : 'border-border bg-surface-secondary/50 text-muted hover:text-foreground'
                                        }`}
                                        type='button'
                                        onClick={() =>
                                            onChange({
                                                ...condition,
                                                case_sensitive: !condition.case_sensitive,
                                            })
                                        }
                                    >
                                        Aa
                                    </button>
                                </Tooltip.Trigger>
                                <Tooltip.Content>
                                    {condition.case_sensitive
                                        ? 'Case-sensitive matching enabled'
                                        : 'Match case sensitively'}
                                </Tooltip.Content>
                            </Tooltip>
                        )}
                        <Button
                            isIconOnly
                            aria-label={`Remove condition ${index + 1}`}
                            className='h-9 w-9'
                            isDisabled={!canRemove}
                            size='sm'
                            variant='ghost'
                            onPress={onRemove}
                        >
                            <Trash2 className='h-4 w-4 text-danger' />
                        </Button>
                    </div>
                </div>
                {condition.operator !== 'EXISTS' && (
                    <div className='min-w-0'>
                        {listOperator ? (
                            <ListValuesInput
                                ariaLabel={`Condition ${index + 1} values`}
                                placeholder={valuePlaceholder(condition.field, condition.operator)}
                                values={condition.values ?? []}
                                onChange={(values) => onChange({ ...condition, values })}
                            />
                        ) : useMultiline ? (
                            <TextArea
                                fullWidth
                                aria-label={`Condition ${index + 1} match value`}
                                className='font-mono text-xs'
                                placeholder={valuePlaceholder(condition.field, condition.operator)}
                                rows={2}
                                spellCheck={false}
                                value={condition.value ?? ''}
                                variant='secondary'
                                onChange={(event) =>
                                    onChange({ ...condition, value: event.target.value })
                                }
                            />
                        ) : (
                            <Input
                                fullWidth
                                aria-label={`Condition ${index + 1} match value`}
                                className='font-mono text-xs'
                                placeholder={valuePlaceholder(condition.field, condition.operator)}
                                spellCheck={false}
                                value={condition.value ?? ''}
                                variant='secondary'
                                onChange={(event) =>
                                    onChange({ ...condition, value: event.target.value })
                                }
                            />
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}

function SortableInlineGroupCard({
    group,
    index,
    canRemove,
    onChange,
    onEditDSL,
    onRemove,
}: {
    group: WAFConditionGroup;
    index: number;
    canRemove: boolean;
    onChange: (group: WAFConditionGroup) => void;
    onEditDSL: () => void;
    onRemove: () => void;
}) {
    const sortable = useSortable({ id: group.id });
    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
        useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
    );

    const reorderConditions = ({ active, over }: DragEndEvent) => {
        if (!over || active.id === over.id) return;
        const from = group.conditions.findIndex((condition) => condition.id === active.id);
        const to = group.conditions.findIndex((condition) => condition.id === over.id);
        if (from >= 0 && to >= 0) {
            onChange({ ...group, conditions: arrayMove(group.conditions, from, to) });
        }
    };

    const canAddCondition = group.conditions.length < MAX_CONDITIONS_PER_GROUP;

    return (
        <div
            ref={sortable.setNodeRef}
            style={{
                transform: CSS.Transform.toString(sortable.transform),
                transition: sortable.transition,
            }}
            className='overflow-hidden rounded-xl border border-border bg-surface'
        >
            <div className='flex flex-wrap items-center justify-between gap-2.5 border-b border-border bg-surface-secondary/40 px-3.5 py-2.5'>
                <div className='flex items-center gap-2'>
                    <button
                        {...sortable.attributes}
                        {...sortable.listeners}
                        aria-label={`Reorder group ${index + 1}`}
                        className='shrink-0 cursor-grab rounded-md p-1.5 text-muted hover:bg-surface hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent'
                        type='button'
                    >
                        <GripVertical className='h-4 w-4' />
                    </button>
                    <span className='text-sm font-semibold text-foreground'>Group {index + 1}</span>
                    <span className='rounded-full bg-surface px-2 py-0.5 text-[11px] font-medium tabular text-muted'>
                        {group.conditions.length}{' '}
                        {group.conditions.length === 1 ? 'condition' : 'conditions'}
                    </span>
                </div>
                <div className='flex flex-wrap items-center gap-1.5'>
                    <div className='w-56 max-w-full'>
                        <SelectField
                            fullWidth
                            ariaLabel={`Group ${index + 1} operator`}
                            options={[
                                { id: 'AND', label: 'Match all conditions (AND)' },
                                { id: 'OR', label: 'Match any condition (OR)' },
                            ]}
                            value={group.operator}
                            variant='secondary'
                            onChange={(operator) =>
                                onChange({
                                    ...group,
                                    operator: operator as WAFConditionGroup['operator'],
                                })
                            }
                        />
                    </div>
                    <Tooltip>
                        <Tooltip.Trigger>
                            <Button
                                isIconOnly
                                aria-label={`Edit group ${index + 1} as DSL`}
                                size='sm'
                                variant='ghost'
                                onPress={onEditDSL}
                            >
                                <Braces className='h-4 w-4' />
                            </Button>
                        </Tooltip.Trigger>
                        <Tooltip.Content>Edit group as DSL</Tooltip.Content>
                    </Tooltip>
                    <Button
                        isIconOnly
                        aria-label={`Remove group ${index + 1}`}
                        isDisabled={!canRemove}
                        size='sm'
                        variant='ghost'
                        onPress={onRemove}
                    >
                        <Trash2 className='h-4 w-4 text-danger' />
                    </Button>
                </div>
            </div>
            <div>
                <DndContext
                    collisionDetection={closestCenter}
                    sensors={sensors}
                    onDragEnd={reorderConditions}
                >
                    <SortableContext
                        items={group.conditions.map((condition) => condition.id)}
                        strategy={verticalListSortingStrategy}
                    >
                        {group.conditions.map((condition, conditionIndex) => (
                            <div key={condition.id}>
                                {conditionIndex > 0 && (
                                    <div className='flex items-center gap-2.5 border-y border-border bg-surface-secondary/20 px-3.5 py-1'>
                                        <span className='font-mono text-[10px] font-semibold tracking-wider text-muted'>
                                            {group.operator}
                                        </span>
                                        <div className='h-px flex-1 bg-border/60' />
                                    </div>
                                )}
                                <SortableInlineConditionRow
                                    canRemove={group.conditions.length > 1}
                                    condition={condition}
                                    index={conditionIndex}
                                    onChange={(next) =>
                                        onChange({
                                            ...group,
                                            conditions: group.conditions.map((item, current) =>
                                                current === conditionIndex ? next : item
                                            ),
                                        })
                                    }
                                    onRemove={() =>
                                        onChange({
                                            ...group,
                                            conditions: group.conditions.filter(
                                                (_, current) => current !== conditionIndex
                                            ),
                                        })
                                    }
                                />
                            </div>
                        ))}
                    </SortableContext>
                </DndContext>
            </div>
            <div className='border-t border-border bg-surface-secondary/20 px-3.5 py-2'>
                <Button
                    isDisabled={!canAddCondition}
                    size='sm'
                    variant='ghost'
                    onPress={() =>
                        onChange({
                            ...group,
                            conditions: [...group.conditions, newCondition()],
                        })
                    }
                >
                    <Plus className='h-3.5 w-3.5' />
                    Add condition
                </Button>
            </div>
        </div>
    );
}

function InlineConditionsBuilder({
    conditions,
    optional,
    onChange,
    onEditGroupDSL,
}: {
    conditions: WAFConditions;
    optional: boolean;
    onChange: (conditions: WAFConditions) => void;
    onEditGroupDSL: (index: number) => void;
}) {
    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
        useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
    );

    const reorderGroups = ({ active, over }: DragEndEvent) => {
        if (!over || active.id === over.id) return;
        const from = conditions.groups.findIndex((group) => group.id === active.id);
        const to = conditions.groups.findIndex((group) => group.id === over.id);
        if (from >= 0 && to >= 0) {
            onChange({ ...conditions, groups: arrayMove(conditions.groups, from, to) });
        }
    };

    const toggleOuterOperator = () =>
        onChange({ ...conditions, operator: conditions.operator === 'AND' ? 'OR' : 'AND' });

    const preview = useMemo(() => conditionsPreviewDSL(conditions), [conditions]);
    const canAddGroup = conditions.groups.length < MAX_GROUPS_PER_RULE;

    return (
        <div className='space-y-3'>
            <div className='flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between'>
                <div>
                    <h3 className='text-sm font-semibold'>
                        {optional ? 'Scope conditions (optional)' : 'Matching conditions'}
                    </h3>
                    <p className='mt-0.5 text-xs text-muted'>
                        {optional
                            ? 'Leave empty to count every request, or add condition groups to narrow scope.'
                            : 'Configure the fields and operators that trigger this rule.'}
                    </p>
                </div>
                {conditions.groups.length > 1 && (
                    <div className='w-full sm:w-56'>
                        <SelectField
                            fullWidth
                            ariaLabel='Combine condition groups'
                            options={[
                                { id: 'AND', label: 'Match all groups (AND)' },
                                { id: 'OR', label: 'Match any group (OR)' },
                            ]}
                            value={conditions.operator}
                            variant='secondary'
                            onChange={(operator) =>
                                onChange({
                                    ...conditions,
                                    operator: operator as WAFConditions['operator'],
                                })
                            }
                        />
                    </div>
                )}
            </div>

            {conditions.groups.length === 0 ? (
                <div className='flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-border bg-surface-secondary/20 px-4 py-4'>
                    <span className='text-sm text-muted'>
                        {optional
                            ? 'Applies to every incoming request.'
                            : 'No condition groups yet.'}
                    </span>
                    <Button
                        size='sm'
                        variant='secondary'
                        onPress={() =>
                            onChange({
                                ...conditions,
                                groups: [newConditionGroup()],
                            })
                        }
                    >
                        <Plus className='h-4 w-4' />
                        Add condition group
                    </Button>
                </div>
            ) : (
                <div className='space-y-2.5'>
                    <DndContext
                        collisionDetection={closestCenter}
                        sensors={sensors}
                        onDragEnd={reorderGroups}
                    >
                        <SortableContext
                            items={conditions.groups.map((group) => group.id)}
                            strategy={verticalListSortingStrategy}
                        >
                            {conditions.groups.map((group, index) => (
                                <div key={group.id} className='space-y-2.5'>
                                    {index > 0 && (
                                        <div className='flex items-center gap-3'>
                                            <div className='h-px flex-1 bg-border' />
                                            <Tooltip>
                                                <Tooltip.Trigger>
                                                    <button
                                                        aria-label={`Switch group combinator from ${conditions.operator}`}
                                                        className='rounded-full border border-border bg-surface-secondary px-2.5 py-0.5 font-mono text-[11px] font-semibold text-foreground transition-colors hover:border-accent hover:text-accent'
                                                        type='button'
                                                        onClick={toggleOuterOperator}
                                                    >
                                                        {conditions.operator}
                                                    </button>
                                                </Tooltip.Trigger>
                                                <Tooltip.Content>
                                                    Click to toggle AND / OR
                                                </Tooltip.Content>
                                            </Tooltip>
                                            <div className='h-px flex-1 bg-border' />
                                        </div>
                                    )}
                                    <SortableInlineGroupCard
                                        canRemove={optional || conditions.groups.length > 1}
                                        group={group}
                                        index={index}
                                        onChange={(next) =>
                                            onChange({
                                                ...conditions,
                                                groups: conditions.groups.map((item, current) =>
                                                    current === index ? next : item
                                                ),
                                            })
                                        }
                                        onEditDSL={() => onEditGroupDSL(index)}
                                        onRemove={() =>
                                            onChange({
                                                ...conditions,
                                                groups: conditions.groups.filter(
                                                    (_, current) => current !== index
                                                ),
                                            })
                                        }
                                    />
                                </div>
                            ))}
                        </SortableContext>
                    </DndContext>

                    <div className='flex flex-wrap items-center justify-between gap-2 pt-0.5'>
                        <Button
                            isDisabled={!canAddGroup}
                            size='sm'
                            variant='secondary'
                            onPress={() =>
                                onChange({
                                    ...conditions,
                                    groups: [...conditions.groups, newConditionGroup()],
                                })
                            }
                        >
                            <Plus className='h-4 w-4' />
                            Add condition group
                        </Button>
                    </div>

                    {preview && (
                        <div className='rounded-lg border border-border bg-surface-secondary/35 px-3 py-2'>
                            <div className='text-[11px] font-medium text-muted'>
                                Expression preview
                            </div>
                            <code className='mt-0.5 block break-all font-mono text-xs text-foreground'>
                                {preview}
                            </code>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
}

function RuleEditorDialog({
    rule,
    ruleIndex,
    ruleSetName,
    onChange,
    onClose,
    onEditGroupDSL,
    onEditRuleDSL,
    onSave,
}: {
    rule: WAFRule | null;
    ruleIndex: number | null;
    ruleSetName: string;
    onChange: (rule: WAFRule) => void;
    onClose: () => void;
    onEditGroupDSL: (index: number) => void;
    onEditRuleDSL: () => void;
    onSave: () => void;
}) {
    const validationError = rule ? ruleValidationError(rule) : null;

    const handleTypeChange = (type: WAFRule['type']) => {
        if (!rule || rule.type === type) return;
        if (type === 'RATE_LIMIT') {
            onChange({
                ...rule,
                type,
                key: rule.key ?? 'CLIENT_IP_PATH',
                requests: rule.requests ?? 60,
                window_seconds: rule.window_seconds ?? 60,
                burst: rule.burst ?? 20,
                backend: rule.backend ?? 'LOCAL',
                failure_mode: rule.failure_mode ?? 'LOCAL',
                action:
                    rule.action.type === 'SHOW_PAGE' && rule.action.status_code === 403
                        ? { ...rule.action, status_code: 429 }
                        : rule.action,
            });
            return;
        }
        onChange({
            ...rule,
            type: 'MATCH',
            conditions: rule.conditions.groups.length > 0 ? rule.conditions : newConditions(),
        });
    };

    return (
        <DialogShell
            clusterContext='none'
            icon={<ShieldCheck className='h-5 w-5 text-accent' />}
            isOpen={Boolean(rule)}
            size='xl'
            subtitle={`${ruleSetName} · Configure conditions and the action to execute when matched.`}
            title={ruleIndex === null ? 'Add rule' : 'Edit rule'}
            onOpenChange={(open) => {
                if (!open) onClose();
            }}
        >
            <div className='max-h-[calc(100dvh-13rem)] space-y-6 overflow-y-auto px-4 py-5 sm:px-6'>
                {rule && (
                    <>
                        <section className='space-y-4'>
                            <div className='flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-surface-secondary/35 px-3.5 py-2.5'>
                                <div className='flex items-center gap-3'>
                                    <ToggleSwitch
                                        label='Rule enabled'
                                        isSelected={rule.enabled}
                                        onChange={(enabled) => onChange({ ...rule, enabled })}
                                    />
                                    <div className='min-w-0'>
                                        <div className='text-xs font-semibold text-foreground'>
                                            {rule.enabled ? 'Rule enabled' : 'Rule paused'}
                                        </div>
                                        <div className='text-[11px] text-muted'>
                                            {rule.enabled
                                                ? 'Evaluated in order when WAF is active.'
                                                : 'Skipped until re-enabled.'}
                                        </div>
                                    </div>
                                </div>
                                <Button size='sm' variant='secondary' onPress={onEditRuleDSL}>
                                    <Braces className='h-4 w-4' />
                                    Edit DSL
                                </Button>
                            </div>

                            <div className='grid gap-4 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end'>
                                <div className='flex min-w-0 flex-col gap-1.5 text-sm font-medium'>
                                    <label htmlFor='waf-rule-name'>Rule name</label>
                                    <Input
                                        fullWidth
                                        aria-label='Rule name'
                                        autoFocus={ruleIndex === null}
                                        id='waf-rule-name'
                                        maxLength={128}
                                        placeholder='e.g. Block non-GET admin requests'
                                        value={rule.name}
                                        variant='secondary'
                                        onChange={(event) =>
                                            onChange({ ...rule, name: event.target.value })
                                        }
                                    />
                                </div>
                                <div className='flex flex-col gap-1.5 text-sm font-medium'>
                                    <span>Rule type</span>
                                    <Tabs
                                        aria-label='Rule type'
                                        selectedKey={rule.type}
                                        onSelectionChange={(key) =>
                                            handleTypeChange(String(key) as WAFRule['type'])
                                        }
                                    >
                                        <Tabs.ListContainer>
                                            <Tabs.List aria-label='Rule type' className='w-auto'>
                                                <Tabs.Tab
                                                    className='whitespace-nowrap px-3.5'
                                                    id='MATCH'
                                                >
                                                    Request match
                                                    <Tabs.Indicator />
                                                </Tabs.Tab>
                                                <Tabs.Tab
                                                    className='whitespace-nowrap px-3.5'
                                                    id='RATE_LIMIT'
                                                >
                                                    Rate limit
                                                    <Tabs.Indicator />
                                                </Tabs.Tab>
                                            </Tabs.List>
                                        </Tabs.ListContainer>
                                    </Tabs>
                                </div>
                            </div>

                            {rule.type === 'RATE_LIMIT' && (
                                <div className='space-y-3 rounded-xl border border-border bg-surface-secondary/25 p-4'>
                                    <div className='flex flex-wrap items-center justify-between gap-2'>
                                        <h3 className='text-sm font-semibold'>Rate limit</h3>
                                        <span className='text-xs text-muted'>
                                            {ruleRateSummary(rule)}
                                        </span>
                                    </div>
                                    <div className='grid gap-3 sm:grid-cols-2 xl:grid-cols-4'>
                                        <SelectField
                                            fullWidth
                                            label='Counter key'
                                            options={Object.entries(rateKeyLabels).map(
                                                ([id, label]) => ({ id, label })
                                            )}
                                            value={rule.key ?? 'CLIENT_IP_PATH'}
                                            variant='secondary'
                                            onChange={(key) => onChange({ ...rule, key })}
                                        />
                                        {(rule.key === 'HEADER' || rule.key === 'COOKIE') && (
                                            <div className='flex flex-col gap-1.5 text-sm font-medium'>
                                                <span>Key name</span>
                                                <Input
                                                    fullWidth
                                                    aria-label='Key name'
                                                    className='font-mono text-xs'
                                                    placeholder={
                                                        rule.key === 'HEADER'
                                                            ? 'e.g. X-API-Key'
                                                            : 'e.g. session_id'
                                                    }
                                                    value={rule.key_name ?? ''}
                                                    variant='secondary'
                                                    onChange={(event) =>
                                                        onChange({
                                                            ...rule,
                                                            key_name: event.target.value,
                                                        })
                                                    }
                                                />
                                            </div>
                                        )}
                                        <NumericInput
                                            label='Requests'
                                            max={1_000_000}
                                            min={1}
                                            value={rule.requests ?? 60}
                                            onChange={(requests) => onChange({ ...rule, requests })}
                                        />
                                        <NumericInput
                                            label='Window (seconds)'
                                            max={3600}
                                            min={1}
                                            value={rule.window_seconds ?? 60}
                                            onChange={(window_seconds) =>
                                                onChange({ ...rule, window_seconds })
                                            }
                                        />
                                        <NumericInput
                                            label='Burst'
                                            max={(rule.requests ?? 60) * 10}
                                            min={0}
                                            value={rule.burst ?? 20}
                                            onChange={(burst) => onChange({ ...rule, burst })}
                                        />
                                        <SelectField
                                            fullWidth
                                            label='Rate limit storage'
                                            options={[
                                                { id: 'LOCAL', label: 'Per-node (local)' },
                                                { id: 'REDIS', label: 'Shared (Redis)' },
                                            ]}
                                            value={rule.backend ?? 'LOCAL'}
                                            variant='secondary'
                                            onChange={(backend) =>
                                                onChange({
                                                    ...rule,
                                                    backend: backend as WAFRule['backend'],
                                                    failure_mode:
                                                        backend === 'LOCAL'
                                                            ? 'LOCAL'
                                                            : (rule.failure_mode ?? 'LOCAL'),
                                                })
                                            }
                                        />
                                        {rule.backend === 'REDIS' && (
                                            <SelectField
                                                fullWidth
                                                label='Redis failure policy'
                                                options={[
                                                    { id: 'LOCAL', label: 'Use local counter' },
                                                    { id: 'OPEN', label: 'Allow requests' },
                                                    { id: 'CLOSED', label: 'Reject with 503' },
                                                ]}
                                                value={rule.failure_mode ?? 'LOCAL'}
                                                variant='secondary'
                                                onChange={(failure_mode) =>
                                                    onChange({
                                                        ...rule,
                                                        failure_mode:
                                                            failure_mode as WAFRule['failure_mode'],
                                                    })
                                                }
                                            />
                                        )}
                                    </div>
                                </div>
                            )}
                        </section>

                        <section className='border-t border-border pt-5'>
                            <InlineConditionsBuilder
                                conditions={rule.conditions}
                                optional={rule.type === 'RATE_LIMIT'}
                                onChange={(conditions) => onChange({ ...rule, conditions })}
                                onEditGroupDSL={onEditGroupDSL}
                            />
                        </section>

                        <section className='space-y-3 border-t border-border pt-5'>
                            <div>
                                <h3 className='text-sm font-semibold'>Action</h3>
                                <p className='mt-0.5 text-xs text-muted'>
                                    Run this action when the rule matches.
                                </p>
                            </div>
                            <ActionEditor rule={rule} onChange={onChange} />
                        </section>
                    </>
                )}
            </div>
            <DialogFooter>
                <div className='flex w-full flex-wrap items-center justify-between gap-3'>
                    <div className='min-w-0 flex-1 text-xs text-danger'>
                        {validationError ?? ''}
                    </div>
                    <div className='flex items-center gap-2'>
                        <Button variant='ghost' onPress={onClose}>
                            Cancel
                        </Button>
                        <Button
                            isDisabled={Boolean(validationError) || !rule}
                            variant='primary'
                            onPress={onSave}
                        >
                            {ruleIndex === null ? 'Add rule' : 'Save rule'}
                        </Button>
                    </div>
                </div>
            </DialogFooter>
        </DialogShell>
    );
}

function SortableRule({
    rule,
    orderIndex,
    canReorder,
    dimmed,
    onChange,
    onDuplicate,
    onEdit,
    onEditDSL,
    onRemove,
}: {
    rule: WAFRule;
    orderIndex: number;
    canReorder: boolean;
    dimmed: boolean;
    onChange: (rule: WAFRule) => void;
    onDuplicate: () => void;
    onEdit: () => void;
    onEditDSL: () => void;
    onRemove: () => void;
}) {
    const sortable = useSortable({ id: rule.id, disabled: !canReorder });
    const style = {
        transform: CSS.Transform.toString(sortable.transform),
        transition: sortable.transition,
    };
    const badge = actionBadgeMeta(rule);
    const isMuted = dimmed || !rule.enabled;

    return (
        <div
            ref={sortable.setNodeRef}
            style={style}
            className='border-t border-border bg-surface transition-colors first:border-t-0 hover:bg-surface-secondary/20'
        >
            <div className='flex min-h-14 items-center gap-2 px-3 py-2.5'>
                <button
                    {...sortable.attributes}
                    {...sortable.listeners}
                    aria-label={`Reorder ${rule.name}`}
                    className={`rounded-md p-1.5 text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                        canReorder
                            ? 'cursor-grab hover:bg-surface-secondary hover:text-foreground'
                            : 'cursor-not-allowed opacity-35'
                    }`}
                    disabled={!canReorder}
                    type='button'
                >
                    <GripVertical className='h-4 w-4' />
                </button>
                <button
                    className={`min-w-0 flex-1 text-left ${isMuted ? 'opacity-60' : ''}`}
                    type='button'
                    onClick={onEdit}
                >
                    <span className='flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1'>
                        <span className='shrink-0 font-mono text-[11px] tabular text-muted'>
                            #{orderIndex + 1}
                        </span>
                        <span
                            className={`truncate text-sm font-medium ${
                                !rule.enabled ? 'line-through decoration-muted/60' : ''
                            }`}
                        >
                            {rule.name}
                        </span>
                        <span
                            className={`shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium ${badge.className}`}
                        >
                            {badge.label}
                        </span>
                        {rule.type === 'RATE_LIMIT' && (
                            <span className='shrink-0 rounded-full border border-border bg-surface-secondary px-2 py-0.5 text-[11px] font-medium text-muted'>
                                {ruleRateSummary(rule)}
                            </span>
                        )}
                    </span>
                    <span className='mt-1 block truncate font-mono text-xs text-muted'>
                        {ruleConditionsSummary(rule)}
                    </span>
                </button>
                <ToggleSwitch
                    label={`Enable ${rule.name}`}
                    isSelected={rule.enabled}
                    onChange={(enabled) => onChange({ ...rule, enabled })}
                />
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
                            aria-label={`Edit ${rule.name} as DSL`}
                            size='sm'
                            variant='ghost'
                            onPress={onEditDSL}
                        >
                            <Braces className='h-4 w-4' />
                        </Button>
                    </Tooltip.Trigger>
                    <Tooltip.Content>Edit as DSL</Tooltip.Content>
                </Tooltip>
                <Tooltip>
                    <Tooltip.Trigger>
                        <Button
                            isIconOnly
                            aria-label={`Remove ${rule.name}`}
                            size='sm'
                            variant='ghost'
                            onPress={onRemove}
                        >
                            <Trash2 className='h-4 w-4 text-danger' />
                        </Button>
                    </Tooltip.Trigger>
                    <Tooltip.Content>Remove rule</Tooltip.Content>
                </Tooltip>
            </div>
        </div>
    );
}

function SortableRuleSet({
    ruleSet,
    visibleRules,
    waf,
    expanded,
    autoFocusRename,
    canReorder,
    wafEnabled,
    onToggleExpanded,
    onRenameFocused,
    onChange,
    onOpenDSL,
    onRemove,
    onWAFChange,
}: {
    ruleSet: WAFRuleSet;
    visibleRules: { rule: WAFRule; index: number }[];
    waf: SecurityPolicy['waf'];
    expanded: boolean;
    autoFocusRename: boolean;
    canReorder: boolean;
    wafEnabled: boolean;
    onToggleExpanded: () => void;
    onRenameFocused: () => void;
    onChange: (ruleSet: WAFRuleSet) => void;
    onOpenDSL: (request: WAFDSLEditRequest) => void;
    onRemove: () => void;
    onWAFChange: (waf: SecurityPolicy['waf']) => void;
}) {
    const [ruleDraft, setRuleDraft] = useState<WAFRule | null>(null);
    const [ruleIndex, setRuleIndex] = useState<number | null>(null);
    const [renaming, setRenaming] = useState(false);
    const [nameDraft, setNameDraft] = useState(ruleSet.name);
    const renameInputRef = useRef<HTMLInputElement>(null);

    const sortable = useSortable({ id: ruleSet.id, disabled: !canReorder });
    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
        useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
    );
    const style = {
        transform: CSS.Transform.toString(sortable.transform),
        transition: sortable.transition,
    };

    useEffect(() => {
        if (!renaming) setNameDraft(ruleSet.name);
    }, [renaming, ruleSet.name]);

    useEffect(() => {
        if (autoFocusRename) {
            setNameDraft(ruleSet.name);
            setRenaming(true);
            onRenameFocused();
        }
    }, [autoFocusRename, onRenameFocused, ruleSet.name]);

    useEffect(() => {
        if (renaming) {
            const input = renameInputRef.current;
            if (input) {
                input.focus();
                input.select();
            }
        }
    }, [renaming]);

    const startRename = () => {
        setNameDraft(ruleSet.name);
        setRenaming(true);
    };

    const commitRename = () => {
        const trimmed = nameDraft.trim();
        if (trimmed && trimmed !== ruleSet.name) {
            onChange({ ...ruleSet, name: trimmed });
        }
        setRenaming(false);
    };

    const cancelRename = () => {
        setNameDraft(ruleSet.name);
        setRenaming(false);
    };

    const reorderRules = ({ active, over }: DragEndEvent) => {
        if (!over || active.id === over.id) return;
        const from = ruleSet.rules.findIndex((rule) => rule.id === active.id);
        const to = ruleSet.rules.findIndex((rule) => rule.id === over.id);
        if (from >= 0 && to >= 0) {
            onChange({ ...ruleSet, rules: arrayMove(ruleSet.rules, from, to) });
        }
    };

    const openRule = (index: number | null) => {
        setRuleDraft(index === null ? newRule() : createRuleDraft(ruleSet.rules[index]));
        setRuleIndex(index);
    };

    const closeRule = () => {
        setRuleDraft(null);
        setRuleIndex(null);
    };

    const saveRule = () => {
        if (!ruleDraft) return;
        onChange({
            ...ruleSet,
            rules:
                ruleIndex === null
                    ? [...ruleSet.rules, ruleDraft]
                    : ruleSet.rules.map((rule, index) => (index === ruleIndex ? ruleDraft : rule)),
        });
        closeRule();
    };

    const duplicateRule = (index: number) => {
        const copy = cloneRuleWithNewIDs(ruleSet.rules[index]);
        const nextRules = [...ruleSet.rules];
        nextRules.splice(index + 1, 0, copy);
        onChange({ ...ruleSet, rules: nextRules });
    };

    const draftPolicy = (draft: WAFRule) => {
        const next = structuredClone(waf);
        const set = next.rule_sets.find((item) => item.id === ruleSet.id);
        if (!set) return next;
        if (ruleIndex === null) set.rules.push(draft);
        else set.rules[ruleIndex] = draft;
        return next;
    };

    const openRuleDSL = (rule: WAFRule) =>
        onOpenDSL({
            title: 'Edit rule DSL',
            subtitle: `${ruleSet.name} / ${rule.name}`,
            request: {
                scope: 'RULE',
                target: { rule_set_id: ruleSet.id, rule_id: rule.id },
                waf,
            },
            onApply: onWAFChange,
        });

    const openDraftRuleDSL = () => {
        if (!ruleDraft) return;
        const snapshot = draftPolicy(ruleDraft);
        const position = ruleIndex ?? ruleSet.rules.length;
        onOpenDSL({
            title: 'Edit rule DSL',
            subtitle: `${ruleSet.name} / ${ruleDraft.name}`,
            request: {
                scope: 'RULE',
                target: { rule_set_id: ruleSet.id, rule_id: ruleDraft.id },
                waf: snapshot,
            },
            onApply: (next) => {
                const set = next.rule_sets.find((item) => item.id === ruleSet.id);
                if (set?.rules[position]) setRuleDraft(createRuleDraft(set.rules[position]));
            },
        });
    };

    const openDraftGroupDSL = (groupIndex: number) => {
        if (!ruleDraft) return;
        const snapshot = draftPolicy(ruleDraft);
        const position = ruleIndex ?? ruleSet.rules.length;
        const group = ruleDraft.conditions.groups[groupIndex];
        onOpenDSL({
            title: 'Edit condition group DSL',
            subtitle: `${ruleDraft.name} / Group ${groupIndex + 1}`,
            request: {
                scope: 'GROUP',
                target: {
                    rule_set_id: ruleSet.id,
                    rule_id: ruleDraft.id,
                    group_id: group.id,
                },
                waf: snapshot,
            },
            onApply: (next) => {
                const set = next.rule_sets.find((item) => item.id === ruleSet.id);
                if (set?.rules[position]) setRuleDraft(createRuleDraft(set.rules[position]));
            },
        });
    };

    const activeRuleCount = ruleSet.rules.filter((rule) => rule.enabled).length;
    const isDimmed = !wafEnabled || !ruleSet.enabled;

    return (
        <>
            <section
                ref={sortable.setNodeRef}
                style={style}
                className='overflow-hidden rounded-xl border border-border bg-surface'
            >
                <div className='flex flex-wrap items-center gap-2 bg-surface-secondary/40 px-3 py-2.5'>
                    <button
                        {...sortable.attributes}
                        {...sortable.listeners}
                        aria-label={`Reorder ${ruleSet.name}`}
                        className={`rounded-md p-1.5 text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                            canReorder
                                ? 'cursor-grab hover:bg-surface hover:text-foreground'
                                : 'cursor-not-allowed opacity-35'
                        }`}
                        disabled={!canReorder}
                        type='button'
                    >
                        <GripVertical className='h-4 w-4' />
                    </button>

                    {renaming ? (
                        <div className='flex min-w-0 flex-1 items-center gap-1.5'>
                            <div className='min-w-0 flex-1 sm:max-w-sm'>
                                <Input
                                    fullWidth
                                    ref={renameInputRef}
                                    aria-label='Rule set name'
                                    autoFocus
                                    className='text-sm font-semibold'
                                    maxLength={128}
                                    placeholder='Rule set name'
                                    value={nameDraft}
                                    variant='secondary'
                                    onBlur={commitRename}
                                    onChange={(event) => setNameDraft(event.target.value)}
                                    onKeyDown={(event) => {
                                        if (event.key === 'Enter') {
                                            event.preventDefault();
                                            commitRename();
                                        } else if (event.key === 'Escape') {
                                            event.preventDefault();
                                            cancelRename();
                                        }
                                    }}
                                />
                            </div>
                            <Button
                                isIconOnly
                                aria-label='Save rule set name'
                                isDisabled={!nameDraft.trim()}
                                size='sm'
                                variant='ghost'
                                onMouseDown={(event) => event.preventDefault()}
                                onPress={commitRename}
                            >
                                <Check className='h-4 w-4 text-success' />
                            </Button>
                            <Button
                                isIconOnly
                                aria-label='Cancel renaming rule set'
                                size='sm'
                                variant='ghost'
                                onMouseDown={(event) => event.preventDefault()}
                                onPress={cancelRename}
                            >
                                <X className='h-4 w-4 text-muted' />
                            </Button>
                        </div>
                    ) : (
                        <div className='flex min-w-0 flex-1 items-center gap-1.5'>
                            <button
                                aria-expanded={expanded}
                                className={`flex min-w-0 items-center gap-2 text-left ${
                                    isDimmed ? 'opacity-65' : ''
                                }`}
                                type='button'
                                onClick={onToggleExpanded}
                                onDoubleClick={(event) => {
                                    event.stopPropagation();
                                    startRename();
                                }}
                            >
                                {expanded ? (
                                    <ChevronDown className='h-4 w-4 shrink-0 text-muted' />
                                ) : (
                                    <ChevronRight className='h-4 w-4 shrink-0 text-muted' />
                                )}
                                <span className='truncate text-sm font-semibold'>
                                    {ruleSet.name}
                                </span>
                            </button>
                            <Tooltip>
                                <Tooltip.Trigger>
                                    <Button
                                        isIconOnly
                                        aria-label={`Rename ${ruleSet.name}`}
                                        size='sm'
                                        variant='ghost'
                                        onPress={startRename}
                                    >
                                        <Pencil className='h-3.5 w-3.5 text-muted' />
                                    </Button>
                                </Tooltip.Trigger>
                                <Tooltip.Content>Rename rule set</Tooltip.Content>
                            </Tooltip>
                            <span className='shrink-0 rounded-full bg-surface px-2 py-0.5 text-[11px] font-medium tabular text-muted'>
                                {ruleSet.rules.length === 0
                                    ? '0 rules'
                                    : activeRuleCount === ruleSet.rules.length
                                      ? `${ruleSet.rules.length} ${ruleSet.rules.length === 1 ? 'rule' : 'rules'}`
                                      : `${activeRuleCount}/${ruleSet.rules.length} active`}
                            </span>
                            {!ruleSet.enabled && (
                                <span className='shrink-0 rounded-full border border-border bg-surface px-2 py-0.5 text-[11px] font-medium text-muted'>
                                    Paused
                                </span>
                            )}
                        </div>
                    )}

                    <div className='flex items-center gap-1.5'>
                        <ToggleSwitch
                            label={`Enable ${ruleSet.name}`}
                            isSelected={ruleSet.enabled}
                            onChange={(enabled) => onChange({ ...ruleSet, enabled })}
                        />
                        <Button size='sm' variant='secondary' onPress={() => openRule(null)}>
                            <Plus className='h-4 w-4' />
                            Add rule
                        </Button>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label={`Edit ${ruleSet.name} as DSL`}
                                    size='sm'
                                    variant='ghost'
                                    onPress={() =>
                                        onOpenDSL({
                                            title: 'Edit rule set DSL',
                                            subtitle: ruleSet.name,
                                            request: {
                                                scope: 'RULE_SET',
                                                target: { rule_set_id: ruleSet.id },
                                                waf,
                                            },
                                            onApply: onWAFChange,
                                        })
                                    }
                                >
                                    <Braces className='h-4 w-4' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Edit rule set as DSL</Tooltip.Content>
                        </Tooltip>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label={`Remove ${ruleSet.name}`}
                                    size='sm'
                                    variant='ghost'
                                    onPress={onRemove}
                                >
                                    <Trash2 className='h-4 w-4 text-danger' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Remove rule set</Tooltip.Content>
                        </Tooltip>
                    </div>
                </div>
                {expanded && (
                    <DndContext
                        collisionDetection={closestCenter}
                        sensors={sensors}
                        onDragEnd={reorderRules}
                    >
                        <SortableContext
                            items={visibleRules.map(({ rule }) => rule.id)}
                            strategy={verticalListSortingStrategy}
                        >
                            {ruleSet.rules.length === 0 ? (
                                <div className='flex flex-col items-center gap-2 px-4 py-7 text-center'>
                                    <p className='text-sm text-muted'>
                                        No rules in this rule set yet.
                                    </p>
                                    <Button
                                        size='sm'
                                        variant='secondary'
                                        onPress={() => openRule(null)}
                                    >
                                        <Plus className='h-4 w-4' />
                                        Add first rule
                                    </Button>
                                </div>
                            ) : visibleRules.length === 0 ? (
                                <div className='px-4 py-6 text-center text-xs text-muted'>
                                    No rules in this rule set match the current filter.
                                </div>
                            ) : (
                                visibleRules.map(({ rule, index }) => (
                                    <SortableRule
                                        key={rule.id}
                                        canReorder={canReorder}
                                        dimmed={isDimmed}
                                        orderIndex={index}
                                        rule={rule}
                                        onChange={(next) =>
                                            onChange({
                                                ...ruleSet,
                                                rules: ruleSet.rules.map((item, current) =>
                                                    current === index ? next : item
                                                ),
                                            })
                                        }
                                        onDuplicate={() => duplicateRule(index)}
                                        onEdit={() => openRule(index)}
                                        onEditDSL={() => openRuleDSL(rule)}
                                        onRemove={() =>
                                            onChange({
                                                ...ruleSet,
                                                rules: ruleSet.rules.filter(
                                                    (_, current) => current !== index
                                                ),
                                            })
                                        }
                                    />
                                ))
                            )}
                        </SortableContext>
                    </DndContext>
                )}
            </section>
            <RuleEditorDialog
                rule={ruleDraft}
                ruleIndex={ruleIndex}
                ruleSetName={ruleSet.name}
                onChange={setRuleDraft}
                onClose={closeRule}
                onEditGroupDSL={openDraftGroupDSL}
                onEditRuleDSL={openDraftRuleDSL}
                onSave={saveRule}
            />
        </>
    );
}

export function SiteSecuritySettings({
    policy,
    isDirty,
    saving,
    renderDSL,
    validateDSL,
    onChange,
    onDiscard,
    onSave,
    title = 'Web application firewall',
    dslSubtitle = 'Current site policy',
    saveLabel = 'Save security',
    emptyTitle = 'No WAF rule sets yet.',
    inheritedNotice,
}: {
    policy: SecurityPolicy;
    isDirty: boolean;
    saving: boolean;
    renderDSL: (request: WAFDSLRequest) => Promise<WAFDSLRenderResponse>;
    validateDSL: (request: WAFDSLRequest) => Promise<WAFDSLValidationResponse>;
    onChange: (policy: SecurityPolicy) => void;
    onDiscard: () => void;
    onSave: () => void;
    title?: string;
    dslSubtitle?: string;
    saveLabel?: string;
    emptyTitle?: string;
    inheritedNotice?: ReactNode;
}) {
    const {
        value: dslEdit,
        setValue: setDSLEdit,
        visibility,
        key: dialogKey,
    } = useDialogState<WAFDSLEditRequest>();
    const [searchQuery, setSearchQuery] = useState('');
    const [inspectionOpen, setInspectionOpen] = useState(false);
    const [collapsedSetIDs, setCollapsedSetIDs] = useState<Record<string, boolean>>({});
    const [pendingRenameID, setPendingRenameID] = useState<string | null>(null);

    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
        useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates })
    );

    const bodyLimitBytes = policy.waf.body_inspect_limit_bytes ?? DEFAULT_BODY_INSPECT_LIMIT;
    const bodyOverLimitAction = policy.waf.body_over_limit_action ?? 'PARTIAL';
    const bodyLimitValid =
        Number.isInteger(bodyLimitBytes) &&
        bodyLimitBytes >= 1 &&
        bodyLimitBytes <= MAX_BODY_INSPECT_LIMIT;

    const valid = useMemo(
        () =>
            bodyLimitValid &&
            policy.waf.rule_sets.every(
                (set) => set.id.trim() && set.name.trim() && set.rules.every(ruleValid)
            ),
        [bodyLimitValid, policy]
    );

    const stats = useMemo(() => {
        const totalSets = policy.waf.rule_sets.length;
        const totalRules = policy.waf.rule_sets.reduce((acc, set) => acc + set.rules.length, 0);
        const activeRules = policy.waf.rule_sets.reduce(
            (acc, set) => acc + (set.enabled ? set.rules.filter((rule) => rule.enabled).length : 0),
            0
        );
        return { totalSets, totalRules, activeRules };
    }, [policy.waf.rule_sets]);

    const normalizedQuery = searchQuery.trim().toLowerCase();
    const isFiltering = normalizedQuery.length > 0;

    const filteredRuleSets = useMemo(() => {
        return policy.waf.rule_sets
            .map((ruleSet, setIndex) => {
                if (!isFiltering) {
                    return {
                        ruleSet,
                        setIndex,
                        visibleRules: ruleSet.rules.map((rule, index) => ({ rule, index })),
                    };
                }
                const setMatches = ruleSet.name.toLowerCase().includes(normalizedQuery);
                const matchingRules = ruleSet.rules
                    .map((rule, index) => ({ rule, index }))
                    .filter(
                        ({ rule }) =>
                            setMatches ||
                            rule.name.toLowerCase().includes(normalizedQuery) ||
                            rule.action.type.toLowerCase().includes(normalizedQuery) ||
                            ruleConditionsSummary(rule).toLowerCase().includes(normalizedQuery)
                    );
                if (!setMatches && matchingRules.length === 0) return null;
                return { ruleSet, setIndex, visibleRules: matchingRules };
            })
            .filter((item): item is NonNullable<typeof item> => item !== null);
    }, [isFiltering, normalizedQuery, policy.waf.rule_sets]);

    const allCollapsed =
        policy.waf.rule_sets.length > 0 &&
        policy.waf.rule_sets.every((set) => Boolean(collapsedSetIDs[set.id]));

    const toggleExpandAll = () => {
        if (allCollapsed) {
            setCollapsedSetIDs({});
        } else {
            const next: Record<string, boolean> = {};
            for (const set of policy.waf.rule_sets) next[set.id] = true;
            setCollapsedSetIDs(next);
        }
    };

    const reorderSets = ({ active, over }: DragEndEvent) => {
        if (!over || active.id === over.id) return;
        const from = policy.waf.rule_sets.findIndex((set) => set.id === active.id);
        const to = policy.waf.rule_sets.findIndex((set) => set.id === over.id);
        if (from >= 0 && to >= 0) {
            onChange({
                ...policy,
                waf: { ...policy.waf, rule_sets: arrayMove(policy.waf.rule_sets, from, to) },
            });
        }
    };

    const updateSets = (rule_sets: WAFRuleSet[]) =>
        onChange({ ...policy, waf: { ...policy.waf, rule_sets } });

    const addRuleSet = () => {
        const created = newRuleSet();
        updateSets([created, ...policy.waf.rule_sets]);
        setCollapsedSetIDs((current) => {
            const next = { ...current };
            delete next[created.id];
            return next;
        });
        setSearchQuery('');
        setPendingRenameID(created.id);
    };

    const showInspectionPanel = inspectionOpen || !bodyLimitValid;

    return (
        <div className='space-y-4'>
            <ContentCard noPadding>
                <div className='flex flex-col gap-3 border-b border-border px-5 py-4 sm:flex-row sm:items-center sm:justify-between'>
                    <div className='min-w-0'>
                        <div className='flex flex-wrap items-center gap-2'>
                            <h2 className='text-sm font-semibold'>{title}</h2>
                            <span
                                className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                                    policy.waf.enabled
                                        ? 'border-success/25 bg-success/12 text-success'
                                        : 'border-border bg-surface-secondary text-muted'
                                }`}
                            >
                                {policy.waf.enabled ? 'Active' : 'Paused'}
                            </span>
                        </div>
                        <p className='mt-1 text-xs tabular text-muted'>
                            {stats.totalSets} {stats.totalSets === 1 ? 'rule set' : 'rule sets'} ·{' '}
                            {stats.activeRules}/{stats.totalRules} active{' '}
                            {stats.totalRules === 1 ? 'rule' : 'rules'} · Evaluated top to bottom
                        </p>
                    </div>
                    <div className='flex flex-wrap items-center gap-2.5'>
                        <ToggleSwitch
                            label='Enable WAF'
                            isSelected={policy.waf.enabled}
                            onChange={(enabled) =>
                                onChange({ ...policy, waf: { ...policy.waf, enabled } })
                            }
                        />
                        <Button size='sm' variant='secondary' onPress={addRuleSet}>
                            <Plus className='h-4 w-4' />
                            Add rule set
                        </Button>
                        <Tooltip>
                            <Tooltip.Trigger>
                                <Button
                                    isIconOnly
                                    aria-label='Edit WAF policy as DSL'
                                    size='sm'
                                    variant='ghost'
                                    onPress={() =>
                                        setDSLEdit({
                                            title: 'Edit WAF policy DSL',
                                            subtitle: dslSubtitle,
                                            request: {
                                                scope: 'POLICY',
                                                target: {},
                                                waf: policy.waf,
                                            },
                                            onApply: (waf) => onChange({ ...policy, waf }),
                                        })
                                    }
                                >
                                    <Braces className='h-4 w-4' />
                                </Button>
                            </Tooltip.Trigger>
                            <Tooltip.Content>Edit policy as DSL</Tooltip.Content>
                        </Tooltip>
                    </div>
                </div>

                {inheritedNotice}

                {!policy.waf.enabled && (
                    <div className='border-b border-border bg-surface-secondary/35 px-5 py-2.5 text-xs text-muted'>
                        WAF enforcement is paused. You can continue organizing and editing rules
                        below; they will take effect when WAF is enabled and published.
                    </div>
                )}

                <div className='border-b border-border px-5 py-3'>
                    <button
                        aria-expanded={showInspectionPanel}
                        className='flex w-full items-center justify-between gap-3 text-left'
                        type='button'
                        onClick={() => setInspectionOpen((open) => !open)}
                    >
                        <span className='flex min-w-0 items-center gap-2 text-xs font-medium text-foreground'>
                            <SlidersHorizontal className='h-3.5 w-3.5 shrink-0 text-muted' />
                            <span>Request body inspection</span>
                            <span className='truncate font-normal text-muted'>
                                · Limit {formatBytes(bodyLimitBytes)} ·{' '}
                                {bodyOverLimitAction === 'BLOCK'
                                    ? 'Reject with 413'
                                    : 'Inspect up to limit'}
                            </span>
                        </span>
                        {showInspectionPanel ? (
                            <ChevronDown className='h-4 w-4 shrink-0 text-muted' />
                        ) : (
                            <ChevronRight className='h-4 w-4 shrink-0 text-muted' />
                        )}
                    </button>
                    {showInspectionPanel && (
                        <div className='mt-3 grid gap-4 border-t border-border pt-3 sm:grid-cols-2'>
                            <FormField
                                error={
                                    bodyLimitValid
                                        ? undefined
                                        : 'Body inspection limit must be between 1 B and 64 MB.'
                                }
                                hint='Maximum request body bytes buffered for body rules (up to 64 MB).'
                                htmlFor='waf-body-inspect-limit'
                                label='Body inspection limit'
                            >
                                <ByteSizeInput
                                    bytes={bodyLimitBytes}
                                    defaultUnit='KB'
                                    id='waf-body-inspect-limit'
                                    maximumBytes={MAX_BODY_INSPECT_LIMIT}
                                    minimumBytes={1}
                                    onChange={(body_inspect_limit_bytes) =>
                                        onChange({
                                            ...policy,
                                            waf: { ...policy.waf, body_inspect_limit_bytes },
                                        })
                                    }
                                />
                            </FormField>
                            <SelectField
                                fullWidth
                                label='When body exceeds limit'
                                options={[
                                    {
                                        id: 'PARTIAL',
                                        label: 'Inspect up to the limit and pass through',
                                    },
                                    { id: 'BLOCK', label: 'Reject with 413' },
                                ]}
                                value={bodyOverLimitAction}
                                variant='secondary'
                                onChange={(value) =>
                                    onChange({
                                        ...policy,
                                        waf: {
                                            ...policy.waf,
                                            body_over_limit_action: value as 'BLOCK' | 'PARTIAL',
                                        },
                                    })
                                }
                            />
                        </div>
                    )}
                </div>

                <div className='space-y-4 p-5'>
                    {policy.waf.rule_sets.length > 0 && (
                        <div className='flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between'>
                            <div className='relative min-w-0 flex-1 sm:max-w-sm'>
                                <Search
                                    aria-hidden='true'
                                    className='pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted'
                                />
                                <Input
                                    fullWidth
                                    aria-label='Filter rule sets and rules'
                                    className='pl-9 pr-8'
                                    placeholder='Filter rule sets, rules, conditions…'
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
                            <div className='flex items-center gap-2'>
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
                        </div>
                    )}

                    <DndContext
                        collisionDetection={closestCenter}
                        sensors={sensors}
                        onDragEnd={reorderSets}
                    >
                        <SortableContext
                            items={filteredRuleSets.map(({ ruleSet }) => ruleSet.id)}
                            strategy={verticalListSortingStrategy}
                        >
                            <div className='space-y-3'>
                                {policy.waf.rule_sets.length === 0 ? (
                                    <div className='flex flex-col items-center gap-2.5 rounded-xl border border-dashed border-border px-5 py-10 text-center'>
                                        <p className='text-sm text-muted'>{emptyTitle}</p>
                                        <Button size='sm' variant='secondary' onPress={addRuleSet}>
                                            <Plus className='h-4 w-4' />
                                            Create first rule set
                                        </Button>
                                    </div>
                                ) : filteredRuleSets.length === 0 ? (
                                    <div className='flex flex-col items-center gap-2 rounded-xl border border-dashed border-border px-5 py-8 text-center'>
                                        <p className='text-sm text-muted'>
                                            No rule sets or rules match &ldquo;{searchQuery}&rdquo;.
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
                                    filteredRuleSets.map(({ ruleSet, setIndex, visibleRules }) => (
                                        <SortableRuleSet
                                            key={ruleSet.id}
                                            autoFocusRename={pendingRenameID === ruleSet.id}
                                            canReorder={!isFiltering}
                                            expanded={isFiltering || !collapsedSetIDs[ruleSet.id]}
                                            ruleSet={ruleSet}
                                            visibleRules={visibleRules}
                                            waf={policy.waf}
                                            wafEnabled={policy.waf.enabled}
                                            onChange={(next) =>
                                                updateSets(
                                                    policy.waf.rule_sets.map((item, current) =>
                                                        current === setIndex ? next : item
                                                    )
                                                )
                                            }
                                            onOpenDSL={setDSLEdit}
                                            onRemove={() =>
                                                updateSets(
                                                    policy.waf.rule_sets.filter(
                                                        (_, current) => current !== setIndex
                                                    )
                                                )
                                            }
                                            onRenameFocused={() => setPendingRenameID(null)}
                                            onToggleExpanded={() =>
                                                setCollapsedSetIDs((current) => ({
                                                    ...current,
                                                    [ruleSet.id]: !current[ruleSet.id],
                                                }))
                                            }
                                            onWAFChange={(waf) => onChange({ ...policy, waf })}
                                        />
                                    ))
                                )}
                            </div>
                        </SortableContext>
                    </DndContext>
                </div>
            </ContentCard>
            <SettingsActionBar
                error={
                    !valid
                        ? !bodyLimitValid
                            ? 'Set a valid body inspection limit before saving.'
                            : 'Complete every rule set name, rule, and action before saving.'
                        : undefined
                }
                isDirty={isDirty}
                isDiscardDisabled={saving}
                onDiscard={onDiscard}
            >
                <Button isDisabled={!valid || saving} onPress={onSave}>
                    <Save className='h-4 w-4' />
                    {saving ? 'Saving…' : saveLabel}
                </Button>
            </SettingsActionBar>
            {dslEdit && (
                <Suspense fallback={null}>
                    <WAFDSLEditorDialog
                        key={dialogKey}
                        visibility={visibility}
                        renderDSL={renderDSL}
                        validateDSL={validateDSL}
                        value={visibility.isOpen ? dslEdit : null}
                        onClose={() => setDSLEdit(null)}
                    />
                </Suspense>
            )}
        </div>
    );
}
