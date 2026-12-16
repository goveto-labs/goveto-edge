import type { ReleaseUpdateStatus } from '@/api/index.ts';

import { Alert, Button, Chip, useOverlayState } from '@heroui/react';
import { ArrowUpCircle, Check, Copy, ExternalLink, RefreshCw, SkipForward } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { adminSettingsApi } from '@/api/index.ts';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { useAuth } from '@/hooks/useAuth.ts';

export const SKIPPED_RELEASE_STORAGE_KEY = 'goveto.skipped_release_version';

function readSkippedVersion(): string | null {
    try {
        const value = window.localStorage.getItem(SKIPPED_RELEASE_STORAGE_KEY);
        return value?.trim() || null;
    } catch {
        return null;
    }
}

function writeSkippedVersion(version: string) {
    try {
        window.localStorage.setItem(SKIPPED_RELEASE_STORAGE_KEY, version);
    } catch {
        // Ignore storage errors (private mode / quota exceeded).
    }
}

function CopyCommandBlock({ label, command }: { label: string; command: string }) {
    const [copied, setCopied] = useState(false);

    const handleCopy = async () => {
        try {
            await navigator.clipboard.writeText(command);
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1800);
        } catch {
            setCopied(false);
        }
    };

    return (
        <div className='space-y-1.5'>
            <div className='flex items-center justify-between text-xs font-medium text-muted'>
                <span>{label}</span>
                <Button
                    aria-label={`Copy ${label}`}
                    size='sm'
                    variant='ghost'
                    onPress={() => void handleCopy()}
                >
                    {copied ? (
                        <>
                            <Check aria-hidden='true' className='h-3.5 w-3.5 text-success' />
                            <span>Copied</span>
                        </>
                    ) : (
                        <>
                            <Copy aria-hidden='true' className='h-3.5 w-3.5' />
                            <span>Copy</span>
                        </>
                    )}
                </Button>
            </div>
            <pre className='overflow-x-auto rounded-lg border border-border/70 bg-surface-secondary/70 px-3 py-2 font-mono text-xs text-foreground'>
                <code>{command}</code>
            </pre>
        </div>
    );
}

export function UpdateNotifier() {
    const { user } = useAuth();
    const isAdmin = user?.role === 'ADMIN';
    const dialog = useOverlayState();

    const [status, setStatus] = useState<ReleaseUpdateStatus | null>(null);
    const [skippedVersion, setSkippedVersion] = useState<string | null>(() => readSkippedVersion());
    const [checking, setChecking] = useState(false);
    const [refreshError, setRefreshError] = useState<string | null>(null);

    useEffect(() => {
        if (!isAdmin) {
            setStatus(null);
            return;
        }

        const controller = new AbortController();
        let active = true;

        adminSettingsApi
            .updateCheck(false, controller.signal)
            .then((next) => {
                if (active) {
                    setStatus(next);
                }
            })
            .catch(() => {
                // Non-blocking background check; stay quiet on offline/cancelled checks.
            });

        return () => {
            active = false;
            controller.abort();
        };
    }, [isAdmin]);

    const handleRefresh = useCallback(async () => {
        setChecking(true);
        setRefreshError(null);
        try {
            const next = await adminSettingsApi.updateCheck(true);
            setStatus(next);
            if (next.error) {
                setRefreshError(next.error);
            }
        } catch (err) {
            setRefreshError(err instanceof Error ? err.message : 'Unable to check for updates');
        } finally {
            setChecking(false);
        }
    }, []);

    const latestVersion = status?.latest_version?.trim() ?? '';
    const hasUnignoredUpdate = Boolean(
        isAdmin && status?.update_available && latestVersion && skippedVersion !== latestVersion
    );

    if (!hasUnignoredUpdate && !dialog.isOpen) {
        return null;
    }

    const imageRef =
        status?.image || `ghcr.io/goveto-labs/goveto-edge:${latestVersion || 'latest'}`;
    const composeCommand = `GOVETO_IMAGE_TAG=${latestVersion || 'latest'} docker compose pull control-api && GOVETO_IMAGE_TAG=${latestVersion || 'latest'} docker compose up -d control-api`;
    const dockerPullCommand = `docker pull ${imageRef}`;

    const handleSkipVersion = () => {
        if (latestVersion) {
            writeSkippedVersion(latestVersion);
            setSkippedVersion(latestVersion);
        }
        dialog.close();
    };

    return (
        <>
            {hasUnignoredUpdate && (
                <Button
                    aria-label={`Update available: ${latestVersion}`}
                    className='gap-1.5 border-amber-500/40 bg-amber-500/10 text-amber-700 hover:bg-amber-500/15 dark:text-amber-300'
                    size='sm'
                    variant='outline'
                    onPress={dialog.open}
                >
                    <ArrowUpCircle aria-hidden='true' className='h-3.5 w-3.5 shrink-0' />
                    <span className='hidden sm:inline'>Update {latestVersion}</span>
                    <span className='sm:hidden'>Update</span>
                </Button>
            )}

            <DialogShell
                clusterContext='none'
                icon={<ArrowUpCircle aria-hidden='true' className='h-4 w-4' />}
                isOpen={dialog.isOpen}
                size='md'
                subtitle={
                    status?.release_name && status.release_name !== latestVersion
                        ? `${latestVersion} — ${status.release_name}`
                        : latestVersion || undefined
                }
                title='Control-plane update available'
                onOpenChange={dialog.setOpen}
            >
                <div className='space-y-4 text-sm'>
                    <div className='flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/70 bg-surface-secondary/40 px-3.5 py-2.5'>
                        <div className='flex flex-wrap items-center gap-2'>
                            <Chip size='sm' variant='secondary'>
                                Current: {status?.current_version || 'unknown'}
                            </Chip>
                            {latestVersion && (
                                <Chip color='warning' size='sm' variant='soft'>
                                    Latest: {latestVersion}
                                </Chip>
                            )}
                        </div>
                        {status?.release_url && (
                            <a
                                className='inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline'
                                href={status.release_url}
                                rel='noreferrer'
                                target='_blank'
                            >
                                <span>Release notes</span>
                                <ExternalLink aria-hidden='true' className='h-3 w-3' />
                            </a>
                        )}
                    </div>

                    {refreshError && (
                        <Alert status='warning'>
                            <Alert.Title className='text-xs'>{refreshError}</Alert.Title>
                        </Alert>
                    )}

                    <p className='text-muted'>
                        Pull the new container image from GitHub Container Registry and recreate{' '}
                        <code className='rounded bg-surface-secondary px-1 py-0.5 font-mono text-xs text-foreground'>
                            control-api
                        </code>{' '}
                        to complete the upgrade.
                    </p>

                    <CopyCommandBlock
                        command={composeCommand}
                        label='Docker Compose (pull & restart)'
                    />

                    <p className='text-xs text-muted'>
                        If your <code className='font-mono'>.env</code> pins{' '}
                        <code className='font-mono'>GOVETO_IMAGE_TAG</code>, update it to{' '}
                        <code className='font-mono text-foreground'>
                            {latestVersion || 'latest'}
                        </code>{' '}
                        before running <code className='font-mono'>docker compose up -d</code>.
                    </p>

                    <CopyCommandBlock
                        command={dockerPullCommand}
                        label='Standalone container image'
                    />
                </div>

                <DialogFooter>
                    <Button variant='ghost' onPress={handleSkipVersion}>
                        <SkipForward aria-hidden='true' className='h-3.5 w-3.5' />
                        <span>Skip this version</span>
                    </Button>
                    <Button
                        isDisabled={checking}
                        variant='outline'
                        onPress={() => void handleRefresh()}
                    >
                        <RefreshCw
                            aria-hidden='true'
                            className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`}
                        />
                        <span>{checking ? 'Checking...' : 'Check again'}</span>
                    </Button>
                    <Button variant='primary' onPress={dialog.close}>
                        Close
                    </Button>
                </DialogFooter>
            </DialogShell>
        </>
    );
}
