import type { ClusterCachePolicy } from '@/api';

import { Button } from '@heroui/react';
import { Save, SlidersHorizontal } from 'lucide-react';

import { ByteSizeInput } from '@/components/ByteSizeInput.tsx';
import { ContentCard } from '@/components/ContentCard.tsx';
import {
    BypassDirectivesEditor,
    CacheMethodsPicker,
    DEFAULT_BYPASS_DIRECTIVES,
    DEFAULT_CACHE_BODY_BYTES,
    DEFAULT_CACHE_METHODS,
    MAX_CACHE_BODY_BYTES,
    SettingToggle,
} from '@/components/cacheShared.tsx';
import { FormField } from '@/components/FormField.tsx';
import { SettingsActionBar } from '@/components/SettingsActionBar.tsx';

export function ClusterCacheBehavior({
    policy,
    isDirty,
    saving,
    validationError,
    onChange,
    onDiscard,
    onSave,
}: {
    policy: ClusterCachePolicy;
    isDirty?: boolean;
    saving?: boolean;
    validationError?: string;
    onChange: (next: ClusterCachePolicy) => void;
    onDiscard?: () => void;
    onSave?: () => void;
}) {
    const maxBodyBytes = policy.max_body_bytes ?? DEFAULT_CACHE_BODY_BYTES;
    const methods = policy.methods ?? DEFAULT_CACHE_METHODS;
    const bypass = policy.bypass_cache_control ?? DEFAULT_BYPASS_DIRECTIVES;
    const xCache = policy.response_headers?.x_cache ?? true;
    const age = policy.response_headers?.age ?? true;

    return (
        <div className='space-y-4'>
            <ContentCard noPadding>
                <div className='flex items-center gap-3 border-b border-border px-5 py-4'>
                    <span className='flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface-secondary text-muted'>
                        <SlidersHorizontal className='h-4 w-4' />
                    </span>
                    <div>
                        <h2 className='text-sm font-semibold'>
                            Cluster cache defaults &amp; limits
                        </h2>
                        <p className='mt-0.5 text-xs text-muted'>
                            Shared object size limits, response headers, and default method / bypass
                            policies inherited across all sites. Individual rules can override
                            methods and bypass directives.
                        </p>
                    </div>
                </div>

                <div className='space-y-5 p-5'>
                    <div className='grid gap-3 md:grid-cols-2'>
                        <SettingToggle
                            description='Include the X-Cache response header (HIT, MISS, STALE, or BYPASS).'
                            label='Expose X-Cache'
                            selected={xCache}
                            onChange={(nextXCache) =>
                                onChange({
                                    ...policy,
                                    response_headers: {
                                        ...policy.response_headers,
                                        x_cache: nextXCache,
                                        age,
                                    },
                                })
                            }
                        />
                        <SettingToggle
                            description='Include the Age header showing how long the response has been cached.'
                            label='Expose Age'
                            selected={age}
                            onChange={(nextAge) =>
                                onChange({
                                    ...policy,
                                    response_headers: {
                                        ...policy.response_headers,
                                        x_cache: xCache,
                                        age: nextAge,
                                    },
                                })
                            }
                        />
                    </div>

                    <div className='grid gap-5 border-t border-border pt-5 lg:grid-cols-[260px_minmax(0,1fr)]'>
                        <FormField
                            error={
                                maxBodyBytes >= 1 && maxBodyBytes <= MAX_CACHE_BODY_BYTES
                                    ? undefined
                                    : 'Choose a size from 1 B to 4 GB.'
                            }
                            hint='Maximum cacheable response body size per object.'
                            htmlFor='cluster-cache-max-body'
                            label='Maximum object size'
                        >
                            <ByteSizeInput
                                bytes={maxBodyBytes}
                                defaultUnit='MB'
                                id='cluster-cache-max-body'
                                maximumBytes={MAX_CACHE_BODY_BYTES}
                                minimumBytes={1}
                                onChange={(max_body_bytes) =>
                                    onChange({ ...policy, max_body_bytes })
                                }
                            />
                        </FormField>

                        <div className='space-y-2'>
                            <div className='text-sm font-medium'>Default cacheable methods</div>
                            <p className='text-xs text-muted'>
                                Baseline HTTP methods eligible for caching when a rule does not set
                                its own methods.
                            </p>
                            <CacheMethodsPicker
                                ariaLabel='Default cacheable methods'
                                methods={methods}
                                onChange={(nextMethods) =>
                                    onChange({ ...policy, methods: nextMethods })
                                }
                            />
                        </div>
                    </div>

                    <div className='space-y-2 border-t border-border pt-5'>
                        <div className='text-sm font-medium'>Default bypass Cache-Control</div>
                        <p className='text-xs text-muted'>
                            Skip cache lookup and storage when these directives appear in request or
                            origin headers, unless overridden by a rule.
                        </p>
                        <BypassDirectivesEditor
                            directives={bypass}
                            inputId='cluster-cache-bypass-custom'
                            onChange={(bypass_cache_control) =>
                                onChange({ ...policy, bypass_cache_control })
                            }
                        />
                    </div>
                </div>
            </ContentCard>

            {onSave && onDiscard && (
                <SettingsActionBar
                    error={validationError}
                    isDirty={Boolean(isDirty)}
                    isDiscardDisabled={Boolean(saving)}
                    onDiscard={onDiscard}
                >
                    <Button
                        isDisabled={Boolean(saving) || Boolean(validationError)}
                        onPress={onSave}
                    >
                        <Save className='h-4 w-4' />
                        {saving ? 'Saving…' : 'Save cache settings'}
                    </Button>
                </SettingsActionBar>
            )}
        </div>
    );
}
