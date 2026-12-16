import type { LogServerStatus, LogServerTestResult } from '@/api/adminSettings.ts';

import { Alert, Button, Chip, Input, Spinner } from '@heroui/react';
import { CheckCircle2, Database, Loader2, PlugZap } from 'lucide-react';
import { useEffect, useState } from 'react';

import { ApiError, adminSettingsApi } from '@/api';
import { ConfirmDialog } from '@/components/ConfirmDialog.tsx';
import { ContentCard } from '@/components/ContentCard.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';

function validDays(value: string) {
    const days = Number(value);
    return Number.isInteger(days) && days >= 1 && days <= 3650;
}

export function AdminLogServer() {
    const [status, setStatus] = useState<LogServerStatus | null>(null);
    const [secret, setSecret] = useState('');
    const [error, setError] = useState('');
    const [saving, setSaving] = useState<'default' | 'external' | 'remove' | null>(null);
    const [defaultDraft, setDefaultDraft] = useState<string | null>(null);
    const [externalDraft, setExternalDraft] = useState<string | null>(null);
    const [notice, setNotice] = useState('');
    const defaultDays = defaultDraft ?? String(status?.default_retention_days ?? '');
    const externalDays = externalDraft ?? String(status?.external_retention_days ?? '');
    const busy = saving !== null;
    const [testing, setTesting] = useState(false);
    const [testResult, setTestResult] = useState<LogServerTestResult | null>(null);
    const [removing, setRemoving] = useState(false);
    const [unavailable, setUnavailable] = useState(false);

    useEffect(() => {
        if (saving) return;
        let cancelled = false;
        const refresh = async () => {
            try {
                const next = await adminSettingsApi.logServer();
                if (!cancelled) {
                    setStatus(next);
                    setUnavailable(false);
                }
            } catch {
                if (!cancelled) setUnavailable(true);
            }
        };
        void refresh();
        const timer = window.setInterval(refresh, 15000);
        return () => {
            cancelled = true;
            window.clearInterval(timer);
        };
    }, [saving]);

    async function testConnection() {
        setTesting(true);
        setNotice('');
        setError('');
        setTestResult(null);
        try {
            const target = secret.trim();
            const result = await adminSettingsApi.testLogServer(
                target ? { database_secret: target } : {}
            );
            setTestResult(result);
        } catch (err) {
            setError(err instanceof ApiError ? err.message : 'Connection test failed.');
        } finally {
            setTesting(false);
        }
    }

    async function save(target: 'default' | 'external' | 'remove') {
        setSaving(target);
        setError('');
        setNotice('');
        setTestResult(null);
        try {
            const next = await adminSettingsApi.updateLogServer(
                target === 'remove'
                    ? { remove: true }
                    : target === 'default'
                      ? { default_retention_days: Number(defaultDays) }
                      : secret.trim()
                        ? {
                              database_secret: secret.trim(),
                              external_retention_days: Number(externalDays),
                          }
                        : { external_retention_days: Number(externalDays) }
            );
            setStatus(next);
            if (target === 'default') {
                setDefaultDraft(null);
                setNotice('Built-in retention saved.');
            } else {
                setSecret('');
                setExternalDraft(null);
                setRemoving(false);
                if (target === 'external') {
                    setNotice(
                        next.active
                            ? 'External storage settings saved.'
                            : 'Retention saved. It will apply when the external server reconnects.'
                    );
                }
            }
        } catch (err) {
            setError(
                err instanceof ApiError ? err.message : 'Failed to update log storage settings.'
            );
        } finally {
            setSaving(null);
        }
    }

    const canSaveExternal = Boolean(
        status &&
            !busy &&
            !testing &&
            validDays(externalDays) &&
            (secret.trim() ||
                (status.configured && Number(externalDays) !== status.external_retention_days))
    );
    const canSaveDefault = Boolean(
        status &&
            !busy &&
            !testing &&
            validDays(defaultDays) &&
            Number(defaultDays) !== status.default_retention_days
    );
    const canTest = Boolean(status && !saving && !testing && (secret.trim() || status.configured));

    return (
        <ContentCard title='Access log storage'>
            <div className='space-y-4 text-sm'>
                {unavailable ? (
                    <FormError message='Unable to check log storage status. Retrying automatically…' />
                ) : !status ? (
                    <div className='flex items-center gap-2 text-xs text-muted'>
                        <Spinner size='sm' />
                        <span>Checking log storage status…</span>
                    </div>
                ) : (
                    <div
                        className='flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-surface-secondary/35 px-3.5 py-2.5'
                        role='status'
                    >
                        <div className='flex min-w-0 items-center gap-2.5'>
                            <Database aria-hidden='true' className='h-4 w-4 shrink-0 text-muted' />
                            <div className='min-w-0'>
                                <div className='font-medium text-foreground'>
                                    {status.active
                                        ? `External TimescaleDB · ${status.host}`
                                        : status.configured
                                          ? `External server unreachable · ${status.host}`
                                          : 'Built-in analytics database'}
                                </div>
                                <p className='text-xs text-muted'>
                                    {status.active
                                        ? 'Active for incoming access logs and reports.'
                                        : status.configured
                                          ? 'Temporarily storing new logs in the built-in database while retrying.'
                                          : 'Default storage for access logs and analytics reports.'}
                                </p>
                            </div>
                        </div>
                        <Chip
                            className='px-2'
                            color={
                                status.active
                                    ? 'success'
                                    : status.configured
                                      ? 'warning'
                                      : 'default'
                            }
                            size='sm'
                            variant='soft'
                        >
                            {status.active
                                ? 'Connected'
                                : status.configured
                                  ? 'Failover'
                                  : 'Active'}
                        </Chip>
                    </div>
                )}

                <p className='text-xs leading-5 text-muted'>
                    Access logs and reports read from whichever database is currently active.
                    Switching databases does not migrate old records, and reports only display data
                    stored in the active database.
                </p>

                <div className='space-y-3 border-t border-border/70 pt-4'>
                    <h3 className='font-medium'>Raw access log retention</h3>
                    <p className='text-xs leading-5 text-muted'>
                        Choose 1–3650 days per database. TimescaleDB removes expired chunks on a
                        schedule. Shortening retention can permanently delete older logs. With fewer
                        than 3 days, daily reports may be incomplete. Archive files are managed
                        separately.
                    </p>
                    <form
                        className='flex flex-wrap items-end gap-3'
                        onSubmit={(event) => {
                            event.preventDefault();
                            if (canSaveDefault) void save('default');
                        }}
                    >
                        <FormField label='Built-in database (days)' htmlFor='default-log-days'>
                            <Input
                                type='number'
                                id='default-log-days'
                                min={1}
                                max={3650}
                                step={1}
                                required
                                variant='secondary'
                                disabled={!status || busy || testing}
                                value={defaultDays}
                                onChange={(event) => {
                                    setDefaultDraft(event.target.value);
                                    setNotice('');
                                }}
                            />
                        </FormField>
                        <Button type='submit' variant='secondary' isDisabled={!canSaveDefault}>
                            {saving === 'default' ? 'Saving…' : 'Save built-in retention'}
                        </Button>
                    </form>
                    <p className='text-xs text-muted'>
                        Also applies to logs written here during external server outages.
                    </p>
                </div>
                {notice && (
                    <p role='status' className='text-sm text-success'>
                        {notice}
                    </p>
                )}
                {error && !removing && <FormError message={error} />}

                <form
                    className='space-y-4 border-t border-border/70 pt-4'
                    onSubmit={(event) => {
                        event.preventDefault();
                        if (canSaveExternal) void save('external');
                    }}
                >
                    <FormField
                        hint={
                            status?.configured
                                ? 'Requires a dedicated PostgreSQL 18 database with TimescaleDB 2.x enabled. Leave blank to test the active connection, or enter a new URL to replace it. TLS defaults to verify-full.'
                                : 'Requires a dedicated PostgreSQL 18 database with TimescaleDB 2.x enabled. Saving automatically sets up the tables and retention rules. TLS verification defaults to verify-full.'
                        }
                        htmlFor='log-server-url'
                        label='External TimescaleDB URL'
                    >
                        <Input
                            autoComplete='new-password'
                            className='w-full'
                            disabled={busy || testing}
                            id='log-server-url'
                            placeholder={
                                status?.configured
                                    ? `Configured (${status.host}) — enter a new URL to replace`
                                    : 'postgresql://user:password@host:5432/logs'
                            }
                            type='password'
                            value={secret}
                            variant='secondary'
                            onChange={(event) => {
                                setSecret(event.target.value);
                                setNotice('');
                                setError('');
                                setTestResult(null);
                            }}
                        />
                    </FormField>

                    <FormField
                        label='External database (days)'
                        htmlFor='external-log-days'
                        hint='Change retention without entering the saved URL again. Offline servers apply changes on reconnect.'
                    >
                        <Input
                            type='number'
                            id='external-log-days'
                            min={1}
                            max={3650}
                            step={1}
                            required
                            className='max-w-56'
                            variant='secondary'
                            disabled={!status || busy || testing}
                            value={externalDays}
                            onChange={(event) => {
                                setExternalDraft(event.target.value);
                                setNotice('');
                            }}
                        />
                    </FormField>

                    {testResult && (
                        <Alert status='success'>
                            <CheckCircle2 aria-hidden='true' className='h-4 w-4' />
                            <Alert.Content>
                                <Alert.Title>Connection verified</Alert.Title>
                                <Alert.Description>
                                    Connected to {testResult.host} in {testResult.latency_ms} ms
                                    {testResult.server_version
                                        ? ` · PostgreSQL ${testResult.server_version}`
                                        : ''}
                                    {testResult.timescaledb_version
                                        ? ` · TimescaleDB ${testResult.timescaledb_version}`
                                        : ''}
                                    .
                                    {secret.trim()
                                        ? ' Click Connect and save to switch to this database.'
                                        : ''}
                                </Alert.Description>
                            </Alert.Content>
                        </Alert>
                    )}

                    <div className='flex flex-wrap items-center justify-between gap-2 pt-1'>
                        <div className='flex flex-wrap items-center gap-2'>
                            <Button
                                isDisabled={!canTest}
                                type='button'
                                variant='secondary'
                                onPress={() => void testConnection()}
                            >
                                {testing ? (
                                    <Loader2 aria-hidden='true' className='h-4 w-4 animate-spin' />
                                ) : (
                                    <PlugZap aria-hidden='true' className='h-4 w-4' />
                                )}
                                {testing ? 'Testing…' : 'Test connection'}
                            </Button>
                            <Button isDisabled={!canSaveExternal} type='submit' variant='primary'>
                                {saving === 'external' && (
                                    <Loader2 aria-hidden='true' className='h-4 w-4 animate-spin' />
                                )}
                                {saving === 'external'
                                    ? 'Saving…'
                                    : secret.trim() || !status?.configured
                                      ? 'Connect and save'
                                      : 'Save external retention'}
                            </Button>
                        </div>

                        {status?.configured && (
                            <Button
                                isDisabled={busy || testing}
                                type='button'
                                variant='ghost'
                                onPress={() => {
                                    setError('');
                                    setRemoving(true);
                                }}
                            >
                                Use built-in database
                            </Button>
                        )}
                    </div>
                </form>
            </div>

            <ConfirmDialog
                clusterContext='none'
                confirmLabel='Use built-in database'
                description='This disconnects the external TimescaleDB server for the entire instance. Logs already stored there will remain untouched.'
                error={error}
                isOpen={removing}
                loading={saving === 'remove'}
                title='Switch to the built-in database?'
                onConfirm={() => void save('remove')}
                onOpenChange={setRemoving}
            />
        </ContentCard>
    );
}
