import type { CacheKeyConfig, CacheKeyPart, CacheStaleConfig } from '@/api';

import { Button, Input } from '@heroui/react';
import { Plus, X } from 'lucide-react';
import { useState } from 'react';

import { ToggleSwitch } from '@/components/ToggleSwitch.tsx';

export const MAX_CACHE_SECONDS = 31_536_000;
export const MAX_CACHE_BODY_BYTES = 4_294_967_296;
export const DEFAULT_CACHE_BODY_BYTES = 64 << 20;
export const CACHE_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
export const DEFAULT_CACHE_METHODS = ['GET', 'HEAD'];
export const DEFAULT_BYPASS_DIRECTIVES = ['no-store', 'private'];

export const CACHE_KEY_PART_ORDER: CacheKeyPart[] = ['METHOD', 'SCHEME', 'HOST', 'PATH', 'QUERY'];
export const CACHE_KEY_PART_DETAILS: Record<
    CacheKeyPart,
    { label: string; token: string; description: string }
> = {
    METHOD: {
        label: 'Request method',
        token: '{method}',
        description: 'Separates GET, HEAD, and other cacheable methods.',
    },
    SCHEME: {
        label: 'Scheme',
        token: '{scheme}',
        description: 'Separates HTTP and HTTPS requests.',
    },
    HOST: {
        label: 'Hostname',
        token: '{host}',
        description: 'Separates requests sent to different hostnames.',
    },
    PATH: {
        label: 'URI path',
        token: '{path}',
        description: 'Identifies the requested resource and is always required.',
    },
    QUERY: {
        label: 'Query parameters',
        token: '{query}',
        description: 'Separates requests by their query string.',
    },
};

export const BYPASS_PRESETS = [
    { value: 'no-store', description: 'Never cache requests or responses marked no-store.' },
    { value: 'private', description: 'Bypass responses intended for a private cache.' },
    { value: 'no-cache', description: 'Require origin validation instead of using the cache.' },
    { value: 'max-age=0', description: 'Bypass requests that explicitly require fresh content.' },
] as const;

export const COOKIE_NAME_PATTERN = /^[A-Za-z0-9_!#$%&'*+.^`|~-]+$/;
export const HEADER_NAME_PATTERN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
export const BYPASS_DIRECTIVE_PATTERN = /^[a-z][a-z0-9_-]*(?:=[a-z0-9._-]+)?$/;
export const QUERY_PARAM_PATTERN = /^[A-Za-z0-9_.-]+(?:\*)?$/;

export function defaultCacheKey(): CacheKeyConfig {
    return {
        parts: ['METHOD', 'HOST', 'PATH', 'QUERY'],
        headers: [],
        query: { normalize: true },
        cookies: [],
    };
}

export function defaultCacheStale(): CacheStaleConfig {
    return {
        enabled: true,
        if_error_seconds: 86_400,
        while_revalidate_seconds: 30,
    };
}

export function canonicalHeaderName(value: string) {
    return value
        .trim()
        .toLowerCase()
        .split('-')
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join('-');
}

export function splitCommaValues(value: string) {
    return value
        .split(/[\n,]/)
        .map((item) => item.trim())
        .filter(Boolean);
}

export function cacheKeyValid(key: CacheKeyConfig) {
    const parts = key.parts ?? [];
    const headers = key.headers ?? [];
    const cookies = key.cookies ?? [];
    const include = key.query?.include ?? [];
    const exclude = key.query?.exclude ?? [];

    const partsOk =
        parts.includes('PATH') &&
        new Set(parts).size === parts.length &&
        parts.every((part) => CACHE_KEY_PART_ORDER.includes(part));
    const headersOk =
        new Set(headers.map((header) => header.toLowerCase())).size === headers.length &&
        headers.every(
            (header) =>
                HEADER_NAME_PATTERN.test(header) && header.toLowerCase() !== 'accept-encoding'
        );
    const cookiesOk =
        new Set(cookies).size === cookies.length &&
        cookies.every((cookie) => COOKIE_NAME_PATTERN.test(cookie));
    const queryOk =
        !(include.length > 0 && exclude.length > 0) &&
        new Set(include.map((v) => v.toLowerCase())).size === include.length &&
        include.every((v) => QUERY_PARAM_PATTERN.test(v)) &&
        new Set(exclude.map((v) => v.toLowerCase())).size === exclude.length &&
        exclude.every((v) => QUERY_PARAM_PATTERN.test(v));

    return partsOk && headersOk && cookiesOk && queryOk;
}

export function bypassDirectivesValid(values: string[]) {
    return (
        new Set(values.map((value) => value.toLowerCase())).size === values.length &&
        values.every((value) => BYPASS_DIRECTIVE_PATTERN.test(value.trim().toLowerCase()))
    );
}

export function staleConfigValid(stale: CacheStaleConfig) {
    if (!stale.enabled) return true;
    return (
        (stale.if_error_seconds ?? 0) >= 1 &&
        (stale.if_error_seconds ?? 0) <= MAX_CACHE_SECONDS &&
        (stale.while_revalidate_seconds ?? 0) >= 0 &&
        (stale.while_revalidate_seconds ?? 0) <= MAX_CACHE_SECONDS
    );
}

export function SettingToggle({
    label,
    description,
    selected,
    onChange,
}: {
    label: string;
    description: string;
    selected: boolean;
    onChange: (selected: boolean) => void;
}) {
    return (
        <div className='flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-surface-secondary/20 px-4 py-3'>
            <div>
                <div className='text-sm font-medium'>{label}</div>
                <div className='mt-0.5 text-xs leading-5 text-muted'>{description}</div>
            </div>
            <ToggleSwitch label={label} isSelected={selected} onChange={onChange} />
        </div>
    );
}

export function CacheMethodsPicker({
    methods,
    ariaLabel = 'Cacheable HTTP methods',
    onChange,
}: {
    methods: string[];
    ariaLabel?: string;
    onChange: (next: string[]) => void;
}) {
    return (
        <fieldset aria-label={ariaLabel} className='flex flex-wrap gap-1.5'>
            {CACHE_METHODS.map((method) => {
                const selected = methods.includes(method);
                return (
                    <Button
                        aria-pressed={selected}
                        className='min-w-0 px-2.5 font-mono text-xs'
                        key={method}
                        size='sm'
                        variant={selected ? 'primary' : 'secondary'}
                        onPress={() => {
                            const next = selected
                                ? methods.filter((current) => current !== method)
                                : [...methods, method];
                            if (next.length === 0) return;
                            onChange(next.sort((a, b) => a.localeCompare(b)));
                        }}
                    >
                        {method}
                    </Button>
                );
            })}
        </fieldset>
    );
}

export function BypassDirectivesEditor({
    directives,
    inputId,
    onChange,
}: {
    directives: string[];
    inputId: string;
    onChange: (next: string[]) => void;
}) {
    const [draft, setDraft] = useState('');
    const normalized = draft.trim().toLowerCase();
    const canAdd =
        normalized.length > 0 &&
        BYPASS_DIRECTIVE_PATTERN.test(normalized) &&
        !directives.some((item) => item.toLowerCase() === normalized);

    const addCustom = () => {
        if (!canAdd) return;
        onChange([...directives, normalized].sort((a, b) => a.localeCompare(b)));
        setDraft('');
    };

    const togglePreset = (value: string) => {
        const exists = directives.some((item) => item.toLowerCase() === value);
        const next = exists
            ? directives.filter((item) => item.toLowerCase() !== value)
            : [...directives, value];
        onChange(next.sort((a, b) => a.localeCompare(b)));
    };

    return (
        <div className='space-y-2.5'>
            <div className='flex flex-wrap gap-1.5'>
                {BYPASS_PRESETS.map((preset) => {
                    const active = directives.some((item) => item.toLowerCase() === preset.value);
                    return (
                        <Button
                            aria-pressed={active}
                            className='font-mono text-xs'
                            key={preset.value}
                            size='sm'
                            variant={active ? 'primary' : 'secondary'}
                            onPress={() => togglePreset(preset.value)}
                        >
                            {preset.value}
                        </Button>
                    );
                })}
                {directives
                    .filter(
                        (item) =>
                            !BYPASS_PRESETS.some((preset) => preset.value === item.toLowerCase())
                    )
                    .map((custom) => (
                        <span
                            className='inline-flex items-center gap-1 rounded-lg border border-border bg-surface-secondary px-2.5 py-1 font-mono text-xs text-foreground'
                            key={custom.toLowerCase()}
                        >
                            {custom}
                            <button
                                aria-label={`Remove ${custom} bypass directive`}
                                className='rounded p-0.5 text-muted hover:text-foreground'
                                type='button'
                                onClick={() =>
                                    onChange(directives.filter((item) => item !== custom))
                                }
                            >
                                <X className='h-3 w-3' />
                            </button>
                        </span>
                    ))}
            </div>
            <div className='flex gap-2'>
                <Input
                    aria-label='Custom Cache-Control bypass directive'
                    id={inputId}
                    placeholder='Custom directive (e.g. s-maxage=0)'
                    value={draft}
                    variant='secondary'
                    onChange={(event) => setDraft(event.target.value)}
                    onKeyDown={(event) => {
                        if (event.key === 'Enter') {
                            event.preventDefault();
                            addCustom();
                        }
                    }}
                />
                <Button isDisabled={!canAdd} size='sm' variant='secondary' onPress={addCustom}>
                    <Plus className='h-3.5 w-3.5' />
                    Add
                </Button>
            </div>
            {draft && !canAdd && (
                <p className='text-xs text-danger'>
                    Enter a unique lowercase Cache-Control directive such as s-maxage=0.
                </p>
            )}
        </div>
    );
}
