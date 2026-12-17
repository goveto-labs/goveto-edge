import type { SiteOrigin } from '@/api';

import { Button, Chip, Input } from '@heroui/react';
import { Minus, Plus, Server, Trash2 } from 'lucide-react';

import { FormField } from '@/components/FormField.tsx';
import { SelectField } from '@/components/SelectField.tsx';

export type OriginFormItem = SiteOrigin & { localId: string };

const PRIMARY_PRIORITY = 0;
const BACKUP_PRIORITY = 10;

export function createOriginDraft(): OriginFormItem {
    return {
        localId: crypto.randomUUID(),
        protocol: 'HTTP',
        address: '',
        host_header: '',
        weight: 1,
        priority: PRIMARY_PRIORITY,
    };
}

export function originDrafts(origins: SiteOrigin[]): OriginFormItem[] {
    return origins.map((origin) => ({ ...origin, localId: crypto.randomUUID() }));
}

export function serializeOrigins(origins: OriginFormItem[]): SiteOrigin[] {
    return origins.map(({ localId: _, ...origin }) => origin);
}

function normalizedWeight(weight: number | undefined): number {
    return typeof weight === 'number' && Number.isFinite(weight) && weight >= 1
        ? Math.floor(weight)
        : 1;
}

function normalizedPriority(priority: number | undefined): number {
    return typeof priority === 'number' && Number.isFinite(priority) && priority >= 0
        ? Math.floor(priority)
        : PRIMARY_PRIORITY;
}

interface OriginServersEditorProps {
    origins: OriginFormItem[];
    onChange: (origins: OriginFormItem[]) => void;
}

export function OriginServersEditor({ origins, onChange }: OriginServersEditorProps) {
    const isMultiOrigin = origins.length > 1;
    const minPriority = origins.reduce(
        (lowest, origin) => Math.min(lowest, normalizedPriority(origin.priority)),
        Number.POSITIVE_INFINITY
    );
    const activeTierOrigins = origins.filter(
        (origin) => normalizedPriority(origin.priority) === minPriority
    );
    const totalActiveWeight = activeTierOrigins.reduce(
        (sum, origin) => sum + normalizedWeight(origin.weight),
        0
    );
    const allMarkedBackup = isMultiOrigin && minPriority > PRIMARY_PRIORITY;

    const updateOrigin = (localId: string, patch: Partial<SiteOrigin>) => {
        onChange(
            origins.map((origin) => (origin.localId === localId ? { ...origin, ...patch } : origin))
        );
    };

    const removeOrigin = (localId: string) => {
        const remaining = origins.filter((item) => item.localId !== localId);
        if (remaining.length === 1) {
            onChange([{ ...remaining[0], priority: PRIMARY_PRIORITY, weight: 1 }]);
            return;
        }
        onChange(remaining);
    };

    const trafficSharePercent = (origin: OriginFormItem): number | null => {
        if (normalizedPriority(origin.priority) !== minPriority || totalActiveWeight <= 0) {
            return null;
        }
        return Math.round((normalizedWeight(origin.weight) / totalActiveWeight) * 100);
    };

    return (
        <div className='space-y-4'>
            <p className='text-sm text-muted'>
                Requests are forwarded to these upstream servers. Add multiple origins for weighted
                load balancing or automatic failover.
            </p>

            {isMultiOrigin && (
                <div className='rounded-xl border border-border/70 bg-surface-secondary/35 px-4 py-3 text-xs'>
                    <div className='flex flex-wrap items-center justify-between gap-2'>
                        <span className='font-medium text-foreground'>Traffic distribution</span>
                        <div className='flex flex-wrap items-center gap-2 text-muted'>
                            {origins.map((origin, index) => {
                                const share = trafficSharePercent(origin);
                                return (
                                    <span
                                        className='inline-flex items-center gap-1 rounded-md bg-surface px-2 py-0.5 text-xs font-medium text-foreground shadow-xs'
                                        key={origin.localId}
                                    >
                                        Origin {index + 1}
                                        <span className='text-muted'>
                                            {share !== null ? `${share}%` : 'Backup'}
                                        </span>
                                    </span>
                                );
                            })}
                        </div>
                    </div>
                    {allMarkedBackup && (
                        <p className='mt-2 text-amber-600 dark:text-amber-400'>
                            No origin is marked as Primary—all listed origins will act as the active
                            pool.
                        </p>
                    )}
                </div>
            )}

            {origins.map((origin, index) => {
                const weight = normalizedWeight(origin.weight);
                const priority = normalizedPriority(origin.priority);
                const isBackup = isMultiOrigin && priority > PRIMARY_PRIORITY;
                const share = trafficSharePercent(origin);
                const addressId = `origin-${origin.localId}-address`;
                const hostHeaderId = `origin-${origin.localId}-host`;
                const weightId = `origin-${origin.localId}-weight`;

                return (
                    <div
                        className='rounded-xl border border-border bg-surface-secondary/20 p-4'
                        key={origin.localId}
                    >
                        <div className='mb-4 flex flex-wrap items-center justify-between gap-2'>
                            <div className='flex items-center gap-2'>
                                <span className='flex h-6 w-6 items-center justify-center rounded-md bg-surface-secondary text-muted'>
                                    <Server aria-hidden='true' className='h-3.5 w-3.5' />
                                </span>
                                <span className='text-sm font-semibold text-foreground'>
                                    Origin {index + 1}
                                </span>
                                {isBackup ? (
                                    <Chip className='px-2' size='sm' variant='secondary'>
                                        Backup · Failover only
                                    </Chip>
                                ) : (
                                    <Chip className='px-2' color='accent' size='sm' variant='soft'>
                                        {isMultiOrigin
                                            ? `Primary · ${share ?? 100}% traffic`
                                            : 'Primary · 100% traffic'}
                                    </Chip>
                                )}
                            </div>
                            {isMultiOrigin && (
                                <Button
                                    isIconOnly
                                    aria-label={`Remove origin ${index + 1}`}
                                    size='sm'
                                    type='button'
                                    variant='ghost'
                                    onPress={() => removeOrigin(origin.localId)}
                                >
                                    <Trash2 aria-hidden='true' className='h-4 w-4 text-muted' />
                                </Button>
                            )}
                        </div>

                        <div className='grid gap-4 md:grid-cols-2'>
                            <FormField
                                hint='Hostname or IP with optional port.'
                                htmlFor={addressId}
                                label='Origin address'
                                required={index === 0}
                            >
                                <div className='flex gap-2'>
                                    <SelectField
                                        ariaLabel={`Origin ${index + 1} protocol`}
                                        className='w-28 shrink-0'
                                        options={[
                                            { id: 'HTTP', label: 'HTTP' },
                                            { id: 'HTTPS', label: 'HTTPS' },
                                        ]}
                                        value={origin.protocol}
                                        variant='secondary'
                                        onChange={(value) =>
                                            updateOrigin(origin.localId, {
                                                protocol: value as 'HTTP' | 'HTTPS',
                                            })
                                        }
                                    />
                                    <Input
                                        aria-label={`Origin ${index + 1} address`}
                                        className='flex-1'
                                        id={addressId}
                                        placeholder={
                                            origin.protocol === 'HTTPS'
                                                ? 'origin.example.com:443'
                                                : 'origin.example.com:80'
                                        }
                                        required={index === 0}
                                        value={origin.address}
                                        variant='secondary'
                                        onChange={(event) =>
                                            updateOrigin(origin.localId, {
                                                address: event.target.value,
                                            })
                                        }
                                    />
                                </div>
                            </FormField>

                            <FormField
                                hint='Optional. Leave blank to forward the incoming Host header.'
                                htmlFor={hostHeaderId}
                                label='Host header'
                            >
                                <Input
                                    aria-label={`Origin ${index + 1} host header`}
                                    id={hostHeaderId}
                                    placeholder='app.internal (optional)'
                                    value={origin.host_header || ''}
                                    variant='secondary'
                                    onChange={(event) =>
                                        updateOrigin(origin.localId, {
                                            host_header: event.target.value,
                                        })
                                    }
                                />
                            </FormField>
                        </div>

                        {isMultiOrigin ? (
                            <div className='mt-4 grid gap-4 border-t border-border/60 pt-4 md:grid-cols-2'>
                                <div className='flex flex-col gap-1.5'>
                                    <span className='text-sm font-medium text-foreground'>
                                        Routing role
                                    </span>
                                    <fieldset
                                        aria-label={`Origin ${index + 1} routing role`}
                                        className='inline-flex w-fit rounded-lg border border-border bg-surface p-0.5'
                                    >
                                        <button
                                            aria-pressed={!isBackup}
                                            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                                                !isBackup
                                                    ? 'bg-accent text-accent-foreground'
                                                    : 'text-muted hover:text-foreground'
                                            }`}
                                            type='button'
                                            onClick={() =>
                                                updateOrigin(origin.localId, {
                                                    priority: PRIMARY_PRIORITY,
                                                })
                                            }
                                        >
                                            Primary
                                        </button>
                                        <button
                                            aria-pressed={isBackup}
                                            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                                                isBackup
                                                    ? 'bg-accent text-accent-foreground'
                                                    : 'text-muted hover:text-foreground'
                                            }`}
                                            type='button'
                                            onClick={() =>
                                                updateOrigin(origin.localId, {
                                                    priority: BACKUP_PRIORITY,
                                                })
                                            }
                                        >
                                            Backup
                                        </button>
                                    </fieldset>
                                    <p className='text-xs text-muted'>
                                        {isBackup
                                            ? 'Standby failover—only receives traffic if all Primary origins fail.'
                                            : 'Active pool—receives traffic continuously based on weight.'}
                                    </p>
                                </div>

                                <div className='flex flex-col gap-1.5'>
                                    <div className='flex items-center justify-between gap-2'>
                                        <label
                                            className='text-sm font-medium text-foreground'
                                            htmlFor={weightId}
                                        >
                                            Traffic weight
                                        </label>
                                        <span className='text-xs text-muted'>
                                            {share !== null
                                                ? `${share}% of active traffic`
                                                : 'Used during failover'}
                                        </span>
                                    </div>
                                    <div className='flex items-center gap-1.5'>
                                        <Button
                                            isIconOnly
                                            aria-label={`Decrease origin ${index + 1} weight`}
                                            isDisabled={weight <= 1}
                                            size='sm'
                                            type='button'
                                            variant='outline'
                                            onPress={() =>
                                                updateOrigin(origin.localId, {
                                                    weight: Math.max(1, weight - 1),
                                                })
                                            }
                                        >
                                            <Minus aria-hidden='true' className='h-3.5 w-3.5' />
                                        </Button>
                                        <Input
                                            aria-label={`Origin ${index + 1} weight`}
                                            className='w-20 text-center'
                                            id={weightId}
                                            min={1}
                                            type='number'
                                            value={String(weight)}
                                            variant='secondary'
                                            onChange={(event) => {
                                                const parsed = Number.parseInt(
                                                    event.target.value,
                                                    10
                                                );
                                                updateOrigin(origin.localId, {
                                                    weight:
                                                        Number.isFinite(parsed) && parsed >= 1
                                                            ? parsed
                                                            : 1,
                                                });
                                            }}
                                        />
                                        <Button
                                            isIconOnly
                                            aria-label={`Increase origin ${index + 1} weight`}
                                            size='sm'
                                            type='button'
                                            variant='outline'
                                            onPress={() =>
                                                updateOrigin(origin.localId, {
                                                    weight: weight + 1,
                                                })
                                            }
                                        >
                                            <Plus aria-hidden='true' className='h-3.5 w-3.5' />
                                        </Button>
                                    </div>
                                    <p className='text-xs text-muted'>
                                        Relative share within the same role.
                                    </p>
                                </div>
                            </div>
                        ) : (
                            <p className='mt-3 text-xs text-muted'>
                                Receives 100% of traffic. Add another origin to configure load
                                balancing weights or a failover backup.
                            </p>
                        )}
                    </div>
                );
            })}

            <Button
                className='w-fit'
                size='sm'
                type='button'
                variant='outline'
                onPress={() => onChange([...origins, createOriginDraft()])}
            >
                <Plus aria-hidden='true' className='mr-1.5 h-4 w-4' />
                Add origin
            </Button>
        </div>
    );
}
