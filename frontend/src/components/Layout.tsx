import {
    Alert,
    Avatar,
    Button,
    Drawer,
    Input,
    Popover,
    useOverlayState,
    useTheme,
} from '@heroui/react';
import { ChevronLeft, ChevronRight, LogOut, Menu, Moon, Plus, Sun } from 'lucide-react';
import { Suspense, useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

import { AlertBell } from '@/components/AlertBell.tsx';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';
import { PageLoadingBar } from '@/components/LoadingSurface.tsx';
import { PageTransition } from '@/components/PageTransition.tsx';
import { ClusterPicker, navigationFor, Sidebar } from '@/components/Sidebar.tsx';
import { UpdateNotifier } from '@/components/UpdateNotifier.tsx';
import { useAuth } from '@/hooks/useAuth.ts';
import { useCluster } from '@/hooks/useCluster.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import { preloadAllRoutes, scheduleIdle } from '@/routes.tsx';
import { canManageCluster } from '@/utils/rbac.ts';

function Greeting() {
    const { user } = useAuth();
    const hour = new Date().getHours();
    const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
    const name = user?.name || user?.email || user?.id || 'there';

    return (
        <div className='hidden items-center gap-2 lg:flex'>
            <span className='text-sm font-medium text-muted'>
                {greeting}, {name}
            </span>
        </div>
    );
}

function PageTitle({
    pathname,
    isPlatformAdmin,
    canManageAPIKeys,
}: {
    pathname: string;
    isPlatformAdmin: boolean;
    canManageAPIKeys: boolean;
}) {
    const item = useMemo(() => {
        const entries = navigationFor(isPlatformAdmin, canManageAPIKeys).flatMap((entry) => [
            entry,
            ...(entry.children ?? []),
        ]);
        return (
            entries.find((entry) => entry.path === pathname) ??
            entries
                .filter((entry) => entry.path !== '/' && pathname.startsWith(`${entry.path}/`))
                .sort((left, right) => right.path.length - left.path.length)[0]
        );
    }, [canManageAPIKeys, isPlatformAdmin, pathname]);
    const title = item?.label ?? 'Dashboard';

    return <span className='text-lg font-semibold'>{title}</span>;
}

/**
 * In-frame Suspense fallback. Renders inside the app shell so the sidebar and
 * header stay mounted while a route chunk resolves. Pinned to the top-left
 * corner with no label so it is visually continuous with PageTransition's
 * {@link PageSwitchOverlay} — as a route chunk resolves and the data-loading
 * phase begins, the same compact spinner stays in place. Normally unreachable
 * because Layout warms every chunk on idle, but kept as a graceful boundary
 * for slow connections or cache misses.
 */
function ContentFallback() {
    return (
        <div className='pointer-events-none absolute left-0 top-0 z-50 p-1 text-accent'>
            <div className='h-5 w-5 animate-spin rounded-full border-2 border-current border-t-transparent' />
        </div>
    );
}

/**
 * Header account menu: avatar trigger, popover with user details and logout.
 * Replaces the sidebar profile card so the sidebar stays purely navigational.
 */
function UserMenu({
    resolvedTheme,
    onToggleTheme,
    onLogout,
}: {
    resolvedTheme: string | undefined;
    onToggleTheme: () => void;
    onLogout: () => void;
}) {
    const { user } = useAuth();
    const label = user?.name || user?.email || user?.id || 'User';
    const initial = label.slice(0, 1).toUpperCase();
    const secondary = user?.name && user?.email ? user.email : (user?.role ?? '');

    return (
        <Popover>
            <Popover.Trigger>
                <Button
                    aria-label='Account menu'
                    className='h-9 w-9 rounded-full'
                    isIconOnly
                    variant='ghost'
                >
                    <Avatar className='h-7 w-7 text-xs'>
                        <Avatar.Fallback>{initial}</Avatar.Fallback>
                    </Avatar>
                </Button>
            </Popover.Trigger>
            <Popover.Content className='w-64 p-0' placement='bottom end'>
                <div className='flex items-center gap-3 px-4 py-3.5'>
                    <Avatar className='h-9 w-9 shrink-0 text-sm'>
                        <Avatar.Fallback>{initial}</Avatar.Fallback>
                    </Avatar>
                    <div className='min-w-0'>
                        <div className='truncate text-sm font-semibold'>{label}</div>
                        {secondary && (
                            <div className='truncate text-xs text-muted'>{secondary}</div>
                        )}
                    </div>
                </div>
                <div className='border-t border-border p-1.5'>
                    <Button
                        className='w-full justify-start gap-2.5 text-sm font-medium text-muted sm:hidden'
                        variant='ghost'
                        onPress={onToggleTheme}
                    >
                        {resolvedTheme === 'dark' ? (
                            <Sun aria-hidden='true' className='h-4 w-4' />
                        ) : (
                            <Moon aria-hidden='true' className='h-4 w-4' />
                        )}
                        {resolvedTheme === 'dark'
                            ? 'Switch to light theme'
                            : 'Switch to dark theme'}
                    </Button>
                    <Button
                        className='w-full justify-start gap-2.5 text-sm font-medium text-muted'
                        variant='ghost'
                        onPress={onLogout}
                    >
                        <LogOut aria-hidden='true' className='h-4 w-4' />
                        Log out
                    </Button>
                </div>
            </Popover.Content>
        </Popover>
    );
}

export function Layout() {
    const navigate = useNavigate();
    const location = useLocation();
    const { user, logout } = useAuth();
    const {
        clusterId,
        clusters,
        error: clusterError,
        ready: clustersReady,
        createCluster,
    } = useCluster();
    const { resolvedTheme, setTheme } = useTheme();
    const { requestAction } = useUnsavedChanges();
    const mobileMenu = useOverlayState();
    const createModal = useOverlayState();
    const [clusterName, setClusterName] = useState('');
    const [creating, setCreating] = useState(false);
    const [createError, setCreateError] = useState<string | null>(null);
    const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

    // Once the user is inside the app shell, warm every route chunk during idle
    // time so subsequent navigation mounts instantly without hitting Suspense.
    useEffect(() => scheduleIdle(() => preloadAllRoutes()), []);

    const toggleTheme = () => {
        setTheme(resolvedTheme === 'dark' ? 'light' : 'dark');
    };

    const handleLogout = () => {
        requestAction(async () => {
            try {
                await logout();
            } finally {
                navigate('/login');
            }
        }, 'Unsaved changes will be discarded before logging out.');
    };

    const handleCreateCluster = async (event: React.FormEvent) => {
        event.preventDefault();
        setCreating(true);
        setCreateError(null);
        try {
            await createCluster(clusterName);
            setClusterName('');
            createModal.close();
        } catch (err) {
            setCreateError(err instanceof Error ? err.message : 'Unable to create cluster');
        } finally {
            setCreating(false);
        }
    };

    const canManageAPIKeys = canManageCluster(
        clusters.find((cluster) => cluster.id === clusterId)?.role
    );

    return (
        <div className='flex h-full'>
            <a className='skip-link' href='#main-content'>
                Skip to main content
            </a>
            <aside
                className={`hidden flex-col overflow-y-auto border-r border-border bg-surface transition-[width] duration-300 ease-in-out md:flex ${
                    sidebarCollapsed ? 'w-18' : 'w-64'
                }`}
            >
                <Sidebar collapsed={sidebarCollapsed} />
            </aside>

            <div className='flex min-w-0 flex-1 flex-col'>
                <header className='sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border bg-surface/95 px-4 backdrop-blur supports-backdrop-filter:bg-surface/80'>
                    <div className='flex items-center gap-3'>
                        <Drawer state={mobileMenu}>
                            <Drawer.Trigger
                                aria-label='Open navigation'
                                className='inline-flex h-9 w-9 items-center justify-center rounded-lg text-foreground transition-colors hover:bg-surface-secondary md:hidden'
                            >
                                <Menu aria-hidden='true' className='h-5 w-5' />
                            </Drawer.Trigger>
                            <Drawer.Content className='w-70'>
                                <Sidebar
                                    headerSlot={
                                        <div className='flex items-center gap-2 border-b border-border px-3 py-3'>
                                            <div className='min-w-0 flex-1'>
                                                <ClusterPicker />
                                            </div>
                                            <Button
                                                isIconOnly
                                                aria-label='Create cluster'
                                                size='sm'
                                                variant='ghost'
                                                onPress={() => {
                                                    mobileMenu.close();
                                                    setCreateError(null);
                                                    createModal.open();
                                                }}
                                            >
                                                <Plus aria-hidden='true' className='h-4 w-4' />
                                            </Button>
                                        </div>
                                    }
                                    onNavigate={mobileMenu.close}
                                />
                            </Drawer.Content>
                        </Drawer>

                        <Button
                            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                            className='hidden md:flex'
                            isIconOnly
                            size='sm'
                            variant='ghost'
                            onPress={() => setSidebarCollapsed((c) => !c)}
                        >
                            {sidebarCollapsed ? (
                                <ChevronRight aria-hidden='true' className='h-4 w-4' />
                            ) : (
                                <ChevronLeft aria-hidden='true' className='h-4 w-4' />
                            )}
                        </Button>

                        <div className='flex items-center gap-2 md:hidden'>
                            <div className='flex h-8 w-8 items-center justify-center rounded-lg bg-accent text-accent-foreground'>
                                <span className='text-xs font-bold'>G</span>
                            </div>
                            <PageTitle
                                canManageAPIKeys={canManageAPIKeys}
                                isPlatformAdmin={user?.role === 'ADMIN'}
                                pathname={location.pathname}
                            />
                        </div>

                        <div className='hidden md:block'>
                            <Greeting />
                        </div>
                    </div>

                    <div className='flex items-center gap-2 sm:gap-3'>
                        <div className='hidden w-40 md:block lg:w-48'>
                            <ClusterPicker />
                        </div>

                        <Button
                            isIconOnly
                            aria-label='Create cluster'
                            className='hidden md:flex'
                            size='sm'
                            variant='ghost'
                            onPress={() => {
                                setCreateError(null);
                                createModal.open();
                            }}
                        >
                            <Plus className='h-4 w-4' />
                        </Button>

                        <Button
                            isIconOnly
                            aria-label={
                                resolvedTheme === 'dark'
                                    ? 'Switch to light theme'
                                    : 'Switch to dark theme'
                            }
                            className='hidden sm:flex'
                            size='sm'
                            variant='ghost'
                            onPress={toggleTheme}
                        >
                            {resolvedTheme === 'dark' ? (
                                <Sun aria-hidden='true' className='h-4 w-4' />
                            ) : (
                                <Moon aria-hidden='true' className='h-4 w-4' />
                            )}
                        </Button>

                        <UpdateNotifier />

                        <AlertBell />

                        <UserMenu
                            resolvedTheme={resolvedTheme}
                            onLogout={handleLogout}
                            onToggleTheme={toggleTheme}
                        />
                    </div>
                    <PageLoadingBar pathname={location.pathname} />
                </header>

                <main
                    className='flex-1 overflow-y-auto bg-background p-4 md:p-6'
                    id='main-content'
                    tabIndex={-1}
                >
                    <div
                        className={`relative mx-auto min-h-full ${
                            /^\/nodes\/(?!create(?:\/|$))[^/]+/.test(location.pathname) ||
                            /^\/sites\/(?!create(?:\/|$)|logs(?:\/|$)|certificates(?:\/|$)|cache(?:\/|$))[^/]+/.test(
                                location.pathname
                            )
                                ? ''
                                : 'max-w-[1600px]'
                        }`}
                    >
                        {clusterError && <FormError className='mb-6' message={clusterError} />}
                        {clustersReady &&
                            !clusterId &&
                            location.pathname !== '/' &&
                            location.pathname !== '/about' &&
                            !location.pathname.startsWith('/settings/') && (
                                <Alert className='mb-6' status='warning'>
                                    <Alert.Indicator />
                                    <Alert.Content>
                                        <Alert.Title>No cluster selected</Alert.Title>
                                        <Alert.Description>
                                            {clusters.length === 0
                                                ? 'Create a cluster or ask an administrator for access to use cluster features.'
                                                : 'Select a cluster in the header to use cluster features.'}
                                        </Alert.Description>
                                    </Alert.Content>
                                </Alert>
                            )}
                        <Suspense fallback={<ContentFallback />}>
                            <PageTransition />
                        </Suspense>
                    </div>
                </main>
            </div>

            <DialogShell
                clusterContext='none'
                isOpen={createModal.isOpen}
                size='sm'
                title='Create cluster'
                onOpenChange={(open) => {
                    if (!open) setCreateError(null);
                    createModal.setOpen(open);
                }}
            >
                <form className='flex flex-col' onSubmit={handleCreateCluster}>
                    <div className='space-y-4 p-6'>
                        {createError && <FormError message={createError} />}
                        <FormField htmlFor='cluster-name' label='Cluster name' required>
                            <Input
                                autoFocus
                                id='cluster-name'
                                maxLength={80}
                                placeholder='Production edge'
                                required
                                variant='secondary'
                                value={clusterName}
                                onChange={(event) => setClusterName(event.target.value)}
                            />
                        </FormField>
                    </div>
                    <DialogFooter>
                        <Button type='button' variant='ghost' onPress={createModal.close}>
                            Cancel
                        </Button>
                        <Button isDisabled={creating || !clusterName.trim()} type='submit'>
                            {creating ? 'Creating…' : 'Create cluster'}
                        </Button>
                    </DialogFooter>
                </form>
            </DialogShell>
        </div>
    );
}
