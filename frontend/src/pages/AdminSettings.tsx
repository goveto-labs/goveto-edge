import type {
    AdminSettings as AdminSettingsData,
    AuthenticationProviderSettings,
    UpdateAdminSettings,
} from '@/api';

import { Alert, Button, Input, Spinner, Tooltip } from '@heroui/react';
import {
    Activity,
    AlertTriangle,
    Database,
    FileClock,
    KeyRound,
    ListTodo,
    Network,
    Pencil,
    Plus,
    Save,
    ServerCog,
    Settings2,
    ShieldCheck,
    Trash2,
    UserRoundCog,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Navigate, useNavigate, useParams } from 'react-router-dom';

import { ApiError, adminSettingsApi } from '@/api';
import {
    AdminAuthProviderDialog,
    authenticationProviderPresets,
} from '@/components/AdminAuthProviderDialog.tsx';
import { AdminLogServer } from '@/components/AdminLogServer.tsx';
import { ConfirmDialog } from '@/components/ConfirmDialog.tsx';
import { ContentCard } from '@/components/ContentCard.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { SelectField } from '@/components/SelectField.tsx';
import { ToggleSwitch } from '@/components/ToggleSwitch.tsx';
import { ValueListAddField } from '@/components/ValueListAddField.tsx';
import { useAuth } from '@/hooks/useAuth.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import AuditLog from '@/pages/AuditLog.tsx';
import Users from '@/pages/Users.tsx';

type AdminTab = 'logs' | 'general' | 'jobs' | 'authentication' | 'providers' | 'users' | 'audit';

const tabs: Array<{
    id: AdminTab;
    label: string;
    icon: typeof Settings2;
    dividerBefore?: boolean;
}> = [
    { id: 'general', label: 'General', icon: Settings2 },
    { id: 'logs', label: 'Log storage', icon: Database },
    { id: 'jobs', label: 'Jobs', icon: ListTodo },
    { id: 'authentication', label: 'Authentication', icon: ShieldCheck },
    { id: 'providers', label: 'Providers', icon: KeyRound },
    { id: 'users', label: 'Users', icon: UserRoundCog, dividerBefore: true },
    { id: 'audit', label: 'Audit log', icon: FileClock },
];

const headerPresets = [
    {
        id: 'none',
        label: 'None (direct connection)',
        headers: [],
    },
    {
        id: 'standard',
        label: 'Standard proxy',
        headers: ['X-Forwarded-For', 'X-Real-Ip', 'Forwarded'],
    },
    {
        id: 'cloudflare',
        label: 'Cloudflare',
        headers: ['Cf-Connecting-Ip', 'True-Client-Ip', 'X-Forwarded-For'],
    },
    {
        id: 'fastly',
        label: 'Fastly',
        headers: ['Fastly-Client-Ip', 'X-Forwarded-For'],
    },
    {
        id: 'common',
        label: 'All common headers',
        headers: [
            'X-Forwarded-For',
            'X-Real-Ip',
            'Forwarded',
            'Cf-Connecting-Ip',
            'True-Client-Ip',
            'Fastly-Client-Ip',
        ],
    },
] as const;

function errorMessage(error: unknown, fallback: string) {
    return error instanceof ApiError || error instanceof Error ? error.message : fallback;
}

function editable(settings: AdminSettingsData) {
    return {
        agent_gateway_public_address: settings.agent_gateway_public_address,
        http_proxy: settings.http_proxy,
        authentication: settings.authentication,
        job_retention: settings.job_retention,
        agent_auto_upgrade_enabled: settings.agent_auto_upgrade_enabled,
        metrics_enabled: settings.metrics_enabled,
    };
}

function networkSnapshot(settings: AdminSettingsData) {
    return JSON.stringify({
        agent_gateway_public_address: settings.agent_gateway_public_address,
        http_proxy: settings.http_proxy,
    });
}

function presetFor(headers: string[]) {
    const normalized = [...headers]
        .map((header) => header.toLowerCase())
        .sort()
        .join(',');
    return (
        headerPresets.find(
            (preset) =>
                [...preset.headers]
                    .map((header) => header.toLowerCase())
                    .sort()
                    .join(',') === normalized
        )?.id ?? 'custom'
    );
}

function validHeader(value: string) {
    return /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(value) ? '' : 'Enter a valid HTTP header name.';
}

function SettingToggle({
    label,
    description,
    selected,
    disabled,
    onChange,
}: {
    label: string;
    description: string;
    selected: boolean;
    disabled?: boolean;
    onChange: (selected: boolean) => void;
}) {
    return (
        <div className='flex items-start justify-between gap-5'>
            <div>
                <div className='text-sm font-medium'>{label}</div>
                <p className='mt-1 max-w-2xl text-xs leading-5 text-muted'>{description}</p>
            </div>
            <ToggleSwitch
                isDisabled={disabled}
                isSelected={selected}
                label={label}
                onChange={onChange}
            />
        </div>
    );
}

function providerPresetLabel(provider: AuthenticationProviderSettings) {
    return (
        authenticationProviderPresets.find((preset) => preset.id === provider.preset)?.label ??
        provider.type
    );
}

export default function AdminSettings() {
    const { user, loading: authLoading } = useAuth();
    const navigate = useNavigate();
    const params = useParams();
    const requestedTab = (params['*'] ?? '').split('/')[0];
    const tab: AdminTab = tabs.some((item) => item.id === requestedTab)
        ? (requestedTab as AdminTab)
        : 'general';
    const settingsTab =
        tab === 'general' || tab === 'jobs' || tab === 'authentication' || tab === 'providers';

    const [form, setForm] = useState<AdminSettingsData | null>(null);
    const [baseline, setBaseline] = useState('');
    const [baselineNetwork, setBaselineNetwork] = useState('');
    const [providerSecrets, setProviderSecrets] = useState<Record<string, string>>({});
    const [captchaSecret, setCaptchaSecret] = useState('');
    const [metricsToken, setMetricsToken] = useState('');
    const [showMetricsToken, setShowMetricsToken] = useState(false);
    const [providerDialogOpen, setProviderDialogOpen] = useState(false);
    const [editingProvider, setEditingProvider] = useState<AuthenticationProviderSettings | null>(
        null
    );
    const [pendingDeleteProvider, setPendingDeleteProvider] =
        useState<AuthenticationProviderSettings | null>(null);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [restarting, setRestarting] = useState(false);
    const [saved, setSaved] = useState(false);
    const [error, setError] = useState('');
    const loadedSettings = useRef<AdminSettingsData | null>(null);

    const dirty = useMemo(
        () =>
            form !== null &&
            (JSON.stringify(editable(form)) !== baseline ||
                Object.values(providerSecrets).some(Boolean) ||
                captchaSecret.trim() !== '' ||
                metricsToken.trim() !== ''),
        [baseline, captchaSecret, form, providerSecrets, metricsToken]
    );
    const restartAffected = form !== null && networkSnapshot(form) !== baselineNetwork;
    const retentionValid =
        form !== null &&
        form.job_retention.history_days >= 7 &&
        form.job_retention.history_days <= 3650 &&
        form.job_retention.versions_per_site >= 2 &&
        form.job_retention.versions_per_site <= 1000;
    const enabledProviderCount =
        form?.authentication.providers.filter((provider) => provider.enabled).length ?? 0;

    const applySettings = useCallback((settings: AdminSettingsData) => {
        loadedSettings.current = settings;
        setForm(settings);
        setBaseline(JSON.stringify(editable(settings)));
        setBaselineNetwork(networkSnapshot(settings));
        setProviderSecrets({});
        setCaptchaSecret('');
        setMetricsToken('');
        setShowMetricsToken(false);
    }, []);
    const { requestAction } = useUnsavedChanges(dirty, 'admin-settings', () => {
        if (loadedSettings.current) applySettings(loadedSettings.current);
    });

    useEffect(() => {
        if (user?.role !== 'ADMIN' || !settingsTab || form) return;
        let active = true;
        setLoading(true);
        adminSettingsApi
            .get()
            .then((settings) => {
                if (!active) return;
                applySettings(settings);
                setError('');
            })
            .catch((loadError) => {
                if (active) setError(errorMessage(loadError, 'Failed to load admin settings'));
            })
            .finally(() => {
                if (active) setLoading(false);
            });
        return () => {
            active = false;
        };
    }, [applySettings, form, settingsTab, user?.role]);

    if (!authLoading && user?.role !== 'ADMIN') {
        return <Navigate replace to='/' />;
    }

    const updateForm = (next: AdminSettingsData) => {
        setForm(next);
        setRestarting(false);
        setSaved(false);
    };

    const saveSettings = async (event: React.FormEvent) => {
        event.preventDefault();
        if (!form || !dirty) return;
        if (form.metrics_enabled && !form.metrics_token_configured && !metricsToken.trim()) {
            setError('Set a bearer token before enabling Prometheus metrics.');
            return;
        }
        if (form.http_proxy.trust_all && form.http_proxy.client_ip_headers.length === 0) {
            setError('Add at least one client IP header when trusting forwarding headers.');
            return;
        }
        if (!form.authentication.local_login_enabled && enabledProviderCount === 0) {
            setError('Local login or an external provider must remain enabled.');
            return;
        }
        if (
            form.authentication.require_totp &&
            form.authentication.providers.some(
                (provider) => provider.enabled && provider.auto_create_users
            )
        ) {
            setError('Automatic external user creation cannot be combined with required TOTP.');
            return;
        }
        const registration = form.authentication.registration;
        if (registration.enabled && !form.authentication.local_login_enabled) {
            setError('Public registration requires local login.');
            return;
        }
        if (
            registration.enabled &&
            (!registration.captcha_provider ||
                !registration.captcha_site_key.trim() ||
                (!registration.captcha_secret_configured && !captchaSecret.trim()))
        ) {
            setError('Public registration requires a CAPTCHA provider, site key, and secret key.');
            return;
        }
        setSaving(true);
        setError('');
        try {
            const payload: UpdateAdminSettings = {
                ...editable(form),
                metrics_enabled:
                    form.metrics_enabled === loadedSettings.current?.metrics_enabled
                        ? undefined
                        : form.metrics_enabled,
                metrics_token: metricsToken.trim() || undefined,
                authentication: {
                    ...form.authentication,
                    registration: {
                        ...form.authentication.registration,
                        captcha_secret: captchaSecret.trim() || undefined,
                    },
                    providers: form.authentication.providers.map((provider) => ({
                        ...provider,
                        client_secret: providerSecrets[provider.id] || undefined,
                    })),
                },
                restart: true,
            };
            const settings = await adminSettingsApi.update(payload);
            applySettings(settings);
            setRestarting(settings.restarting);
            setSaved(!settings.restarting);
        } catch (saveError) {
            setError(errorMessage(saveError, 'Failed to save admin settings'));
        } finally {
            setSaving(false);
        }
    };

    const openProviderDialog = (provider: AuthenticationProviderSettings | null) => {
        setEditingProvider(provider);
        setProviderDialogOpen(true);
    };

    const applyProvider = (provider: AuthenticationProviderSettings, clientSecret: string) => {
        if (!form) return;
        const exists = form.authentication.providers.some((item) => item.id === provider.id);
        const providers = exists
            ? form.authentication.providers.map((item) =>
                  item.id === provider.id ? provider : item
              )
            : [...form.authentication.providers, provider];
        updateForm({
            ...form,
            authentication: { ...form.authentication, providers },
        });
        if (clientSecret) {
            setProviderSecrets((current) => ({ ...current, [provider.id]: clientSecret }));
        }
        setProviderDialogOpen(false);
        setEditingProvider(null);
    };

    const deleteProvider = (provider: AuthenticationProviderSettings) => {
        if (!form) return;
        updateForm({
            ...form,
            authentication: {
                ...form.authentication,
                providers: form.authentication.providers.filter((item) => item.id !== provider.id),
            },
        });
        setProviderSecrets((current) => {
            const next = { ...current };
            delete next[provider.id];
            return next;
        });
    };

    return (
        <div className='mx-auto max-w-[1400px] space-y-5'>
            <PageHeader
                showCluster={false}
                subtitle='Instance-wide configuration, access, and audit controls.'
                title='Admin settings'
            />

            <div className='grid gap-6 lg:grid-cols-[200px_minmax(0,1fr)]'>
                <nav
                    aria-label='Admin settings sections'
                    className='flex flex-col gap-1 lg:sticky lg:top-0 lg:self-start'
                >
                    {tabs.map((item) => {
                        const Icon = item.icon;
                        return (
                            <div key={item.id}>
                                {item.dividerBefore && (
                                    <div className='my-2 border-t border-border' />
                                )}
                                <button
                                    aria-current={tab === item.id ? 'page' : undefined}
                                    className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors ${tab === item.id ? 'bg-surface-secondary text-foreground' : 'text-muted hover:bg-surface-secondary hover:text-foreground'}`}
                                    type='button'
                                    onClick={() => {
                                        const go = () => navigate(`/settings/admin/${item.id}`);
                                        if (
                                            settingsTab &&
                                            item.id !== 'logs' &&
                                            item.id !== 'users' &&
                                            item.id !== 'audit'
                                        )
                                            go();
                                        else requestAction(go);
                                    }}
                                >
                                    <Icon aria-hidden='true' className='h-4 w-4 shrink-0' />
                                    {item.label}
                                </button>
                            </div>
                        );
                    })}
                </nav>

                <div className='min-w-0 space-y-5'>
                    {tab === 'logs' && <AdminLogServer />}
                    {tab === 'users' && <Users embedded />}
                    {tab === 'audit' && <AuditLog embedded />}

                    {settingsTab && error && <FormError message={error} />}
                    {settingsTab && restarting && (
                        <Alert status='success'>
                            <Alert.Indicator />
                            <Alert.Content>
                                <Alert.Title>Restarting control plane</Alert.Title>
                                <Alert.Description>
                                    The control plane is restarting to apply your network changes.
                                    This page will reconnect automatically once it is back online.
                                </Alert.Description>
                            </Alert.Content>
                        </Alert>
                    )}
                    {settingsTab && saved && (
                        <Alert status='success'>
                            <Alert.Indicator />
                            <Alert.Content>
                                <Alert.Title>Settings saved</Alert.Title>
                                <Alert.Description>The changes are active.</Alert.Description>
                            </Alert.Content>
                        </Alert>
                    )}

                    {settingsTab &&
                        (loading || authLoading || !form ? (
                            <ContentCard>
                                <div className='flex min-h-32 items-center justify-center'>
                                    <Spinner />
                                </div>
                            </ContentCard>
                        ) : (
                            <form className='space-y-5' onSubmit={saveSettings}>
                                {tab === 'general' && (
                                    <div className='space-y-5'>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <ServerCog
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Connectivity
                                                </span>
                                            }
                                        >
                                            <FormField
                                                htmlFor='agent-gateway-public-address'
                                                label='Agent gateway public address'
                                                hint='Public host:port that edge nodes connect to (wrap IPv6 addresses in brackets, e.g. [::1]:8443).'
                                                required
                                            >
                                                <Input
                                                    autoCapitalize='none'
                                                    autoComplete='off'
                                                    id='agent-gateway-public-address'
                                                    placeholder='edge.example.com:8443'
                                                    required
                                                    spellCheck={false}
                                                    value={form.agent_gateway_public_address}
                                                    variant='secondary'
                                                    onChange={(event) =>
                                                        updateForm({
                                                            ...form,
                                                            agent_gateway_public_address:
                                                                event.target.value,
                                                        })
                                                    }
                                                />
                                            </FormField>
                                        </ContentCard>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <Network
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Client IP resolution
                                                </span>
                                            }
                                        >
                                            <div className='gap-3 grid'>
                                                <SettingToggle
                                                    description='Read client IPs from the HTTP headers below for all incoming connections.'
                                                    label='Trust headers from all sources'
                                                    selected={form.http_proxy.trust_all}
                                                    onChange={(trustAll) =>
                                                        updateForm({
                                                            ...form,
                                                            http_proxy: {
                                                                ...form.http_proxy,
                                                                trust_all: trustAll,
                                                            },
                                                        })
                                                    }
                                                />
                                                {form.http_proxy.trust_all && (
                                                    <div className='flex items-center gap-2 py-3 text-xs text-warning'>
                                                        <AlertTriangle
                                                            aria-hidden='true'
                                                            className='mt-0.5 h-4 w-4 shrink-0 text-warning'
                                                        />
                                                        Anyone connecting directly can forge these
                                                        headers. Only enable this if a trusted proxy
                                                        or CDN sits in front of the control plane.
                                                    </div>
                                                )}
                                                <SelectField
                                                    label='Header preset'
                                                    options={[
                                                        ...headerPresets.map((preset) => ({
                                                            id: preset.id,
                                                            label: preset.label,
                                                        })),
                                                        { id: 'custom', label: 'Custom' },
                                                    ]}
                                                    value={presetFor(
                                                        form.http_proxy.client_ip_headers
                                                    )}
                                                    variant='secondary'
                                                    onChange={(value) => {
                                                        const preset = headerPresets.find(
                                                            (item) => item.id === value
                                                        );
                                                        if (!preset) return;
                                                        updateForm({
                                                            ...form,
                                                            http_proxy: {
                                                                ...form.http_proxy,
                                                                trust_all:
                                                                    preset.id === 'none'
                                                                        ? false
                                                                        : form.http_proxy.trust_all,
                                                                client_ip_headers: [
                                                                    ...preset.headers,
                                                                ],
                                                            },
                                                        });
                                                    }}
                                                />
                                                <ValueListAddField
                                                    addLabel='Add header'
                                                    dialogTitle='Add client IP header'
                                                    emptyLabel='No headers selected'
                                                    label='Allowed client IP headers'
                                                    placeholder='X-Forwarded-For'
                                                    validate={validHeader}
                                                    values={form.http_proxy.client_ip_headers}
                                                    onChange={(headers) =>
                                                        updateForm({
                                                            ...form,
                                                            http_proxy: {
                                                                ...form.http_proxy,
                                                                client_ip_headers: headers,
                                                            },
                                                        })
                                                    }
                                                />
                                            </div>
                                        </ContentCard>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <Activity
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Prometheus metrics
                                                </span>
                                            }
                                        >
                                            <div className='space-y-5'>
                                                <SettingToggle
                                                    label='Enable /metrics'
                                                    description='Allow Prometheus to scrape instance-wide metrics using a bearer token. Changes take effect immediately after saving.'
                                                    selected={form.metrics_enabled}
                                                    disabled={saving}
                                                    onChange={(enabled) =>
                                                        updateForm({
                                                            ...form,
                                                            metrics_enabled: enabled,
                                                        })
                                                    }
                                                />
                                                <FormField
                                                    htmlFor='metrics-token'
                                                    label='Bearer token'
                                                    required={
                                                        form.metrics_enabled &&
                                                        !form.metrics_token_configured
                                                    }
                                                    hint={
                                                        form.metrics_token_configured
                                                            ? 'Leave blank to keep the current token. Replacing it invalidates the old token immediately.'
                                                            : 'Use the same token in Prometheus. Save a copy before submitting this form. Only its hash is stored.'
                                                    }
                                                >
                                                    <div className='flex flex-wrap items-center gap-2'>
                                                        <Input
                                                            className='min-w-40 flex-1'
                                                            id='metrics-token'
                                                            autoComplete='new-password'
                                                            autoCapitalize='none'
                                                            spellCheck={false}
                                                            type={
                                                                showMetricsToken
                                                                    ? 'text'
                                                                    : 'password'
                                                            }
                                                            required={
                                                                form.metrics_enabled &&
                                                                !form.metrics_token_configured
                                                            }
                                                            placeholder={
                                                                form.metrics_token_configured
                                                                    ? 'Configured'
                                                                    : 'Enter or generate a token'
                                                            }
                                                            value={metricsToken}
                                                            variant='secondary'
                                                            onChange={(event) => {
                                                                setMetricsToken(event.target.value);
                                                                setSaved(false);
                                                            }}
                                                        />
                                                        <Button
                                                            size='sm'
                                                            type='button'
                                                            variant='secondary'
                                                            isDisabled={!metricsToken || saving}
                                                            onPress={() =>
                                                                setShowMetricsToken(
                                                                    !showMetricsToken
                                                                )
                                                            }
                                                        >
                                                            {showMetricsToken ? 'Hide' : 'Show'}
                                                        </Button>
                                                        <Button
                                                            size='sm'
                                                            type='button'
                                                            variant='secondary'
                                                            isDisabled={saving}
                                                            onPress={() => {
                                                                const bytes =
                                                                    crypto.getRandomValues(
                                                                        new Uint8Array(32)
                                                                    );
                                                                setMetricsToken(
                                                                    Array.from(bytes, (byte) =>
                                                                        byte
                                                                            .toString(16)
                                                                            .padStart(2, '0')
                                                                    ).join('')
                                                                );
                                                                setShowMetricsToken(true);
                                                                setSaved(false);
                                                            }}
                                                        >
                                                            Generate
                                                        </Button>
                                                    </div>
                                                </FormField>
                                            </div>
                                        </ContentCard>
                                    </div>
                                )}

                                {tab === 'authentication' && (
                                    <div className='space-y-5'>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <ShieldCheck
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Sign-in policy
                                                </span>
                                            }
                                        >
                                            <div className='grid gap-3'>
                                                <SettingToggle
                                                    description='Allow users to sign in with an email and password. Keep this enabled while configuring external providers.'
                                                    label='Local login'
                                                    selected={
                                                        form.authentication.local_login_enabled
                                                    }
                                                    onChange={(localLoginEnabled) =>
                                                        updateForm({
                                                            ...form,
                                                            authentication: {
                                                                ...form.authentication,
                                                                local_login_enabled:
                                                                    localLoginEnabled,
                                                            },
                                                        })
                                                    }
                                                />
                                                <SettingToggle
                                                    description='Require all users to set up an authenticator app before accessing the dashboard.'
                                                    label='Require 2FA (TOTP)'
                                                    selected={form.authentication.require_totp}
                                                    onChange={(requireTOTP) =>
                                                        updateForm({
                                                            ...form,
                                                            authentication: {
                                                                ...form.authentication,
                                                                require_totp: requireTOTP,
                                                                providers: requireTOTP
                                                                    ? form.authentication.providers.map(
                                                                          (provider) => ({
                                                                              ...provider,
                                                                              auto_create_users: false,
                                                                          })
                                                                      )
                                                                    : form.authentication.providers,
                                                            },
                                                        })
                                                    }
                                                />
                                            </div>
                                        </ContentCard>

                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <UserRoundCog
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Public registration
                                                </span>
                                            }
                                        >
                                            <div className='space-y-5'>
                                                <SettingToggle
                                                    description='Allow visitors to sign up for a viewer account on the login page (requires CAPTCHA).'
                                                    label='Public registration'
                                                    selected={
                                                        form.authentication.registration.enabled
                                                    }
                                                    onChange={(enabled) =>
                                                        updateForm({
                                                            ...form,
                                                            authentication: {
                                                                ...form.authentication,
                                                                registration: {
                                                                    ...form.authentication
                                                                        .registration,
                                                                    enabled,
                                                                },
                                                            },
                                                        })
                                                    }
                                                />
                                                <div className='grid gap-4 border-t border-border pt-5 sm:grid-cols-2'>
                                                    <SelectField
                                                        id='captcha-provider'
                                                        label='CAPTCHA provider'
                                                        options={[
                                                            {
                                                                id: 'cloudflare',
                                                                label: 'Cloudflare Turnstile',
                                                            },
                                                            {
                                                                id: 'recaptcha',
                                                                label: 'Google reCAPTCHA',
                                                            },
                                                        ]}
                                                        placeholder='Select a provider'
                                                        value={
                                                            form.authentication.registration
                                                                .captcha_provider
                                                        }
                                                        variant='secondary'
                                                        onChange={(captchaProvider) =>
                                                            updateForm({
                                                                ...form,
                                                                authentication: {
                                                                    ...form.authentication,
                                                                    registration: {
                                                                        ...form.authentication
                                                                            .registration,
                                                                        captcha_provider:
                                                                            captchaProvider as
                                                                                | 'cloudflare'
                                                                                | 'recaptcha',
                                                                        captcha_secret_configured:
                                                                            captchaProvider ===
                                                                            form.authentication
                                                                                .registration
                                                                                .captcha_provider
                                                                                ? form
                                                                                      .authentication
                                                                                      .registration
                                                                                      .captcha_secret_configured
                                                                                : false,
                                                                    },
                                                                },
                                                            })
                                                        }
                                                    />
                                                    <FormField
                                                        htmlFor='captcha-site-key'
                                                        label='Site key'
                                                        required={
                                                            form.authentication.registration.enabled
                                                        }
                                                    >
                                                        <Input
                                                            autoComplete='off'
                                                            id='captcha-site-key'
                                                            spellCheck={false}
                                                            required={
                                                                form.authentication.registration
                                                                    .enabled
                                                            }
                                                            value={
                                                                form.authentication.registration
                                                                    .captcha_site_key
                                                            }
                                                            variant='secondary'
                                                            onChange={(event) =>
                                                                updateForm({
                                                                    ...form,
                                                                    authentication: {
                                                                        ...form.authentication,
                                                                        registration: {
                                                                            ...form.authentication
                                                                                .registration,
                                                                            captcha_site_key:
                                                                                event.target.value,
                                                                        },
                                                                    },
                                                                })
                                                            }
                                                        />
                                                    </FormField>
                                                    <FormField
                                                        className='sm:col-span-2'
                                                        htmlFor='captcha-secret'
                                                        label='Secret key'
                                                        hint={
                                                            form.authentication.registration
                                                                .captcha_secret_configured
                                                                ? 'Leave blank to keep the existing secret, or enter a new one to replace it.'
                                                                : 'Encrypted at rest and never shown again after saving.'
                                                        }
                                                        required={
                                                            form.authentication.registration
                                                                .enabled &&
                                                            !form.authentication.registration
                                                                .captcha_secret_configured
                                                        }
                                                    >
                                                        <Input
                                                            autoComplete='new-password'
                                                            id='captcha-secret'
                                                            placeholder={
                                                                form.authentication.registration
                                                                    .captcha_secret_configured
                                                                    ? 'Configured'
                                                                    : undefined
                                                            }
                                                            required={
                                                                form.authentication.registration
                                                                    .enabled &&
                                                                !form.authentication.registration
                                                                    .captcha_secret_configured
                                                            }
                                                            type='password'
                                                            value={captchaSecret}
                                                            variant='secondary'
                                                            onChange={(event) => {
                                                                setCaptchaSecret(
                                                                    event.target.value
                                                                );
                                                                setSaved(false);
                                                            }}
                                                        />
                                                    </FormField>
                                                </div>
                                            </div>
                                        </ContentCard>

                                        <ContentCard
                                            action={
                                                <Button
                                                    size='sm'
                                                    type='button'
                                                    variant='secondary'
                                                    onPress={() =>
                                                        navigate('/settings/admin/providers')
                                                    }
                                                >
                                                    Manage providers
                                                </Button>
                                            }
                                            title='External sign-in'
                                        >
                                            <div className='grid gap-4 sm:grid-cols-3'>
                                                <div>
                                                    <div className='text-xs text-muted'>
                                                        Configured
                                                    </div>
                                                    <div className='tabular mt-1 text-xl font-semibold'>
                                                        {form.authentication.providers.length}
                                                    </div>
                                                </div>
                                                <div>
                                                    <div className='text-xs text-muted'>
                                                        Enabled
                                                    </div>
                                                    <div className='tabular mt-1 text-xl font-semibold'>
                                                        {enabledProviderCount}
                                                    </div>
                                                </div>
                                                <div>
                                                    <div className='text-xs text-muted'>
                                                        Auto-provisioning providers
                                                    </div>
                                                    <div className='tabular mt-1 text-xl font-semibold'>
                                                        {
                                                            form.authentication.providers.filter(
                                                                (provider) =>
                                                                    provider.auto_create_users
                                                            ).length
                                                        }
                                                    </div>
                                                </div>
                                            </div>
                                        </ContentCard>
                                    </div>
                                )}

                                {tab === 'jobs' && (
                                    <div className='space-y-5'>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <ServerCog
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    Agent updates
                                                </span>
                                            }
                                        >
                                            <SettingToggle
                                                description='Automatically update online edge nodes whenever the control plane is upgraded. Turning this off cancels pending updates, while in-progress updates will finish or roll back on their own.'
                                                label='Automatic agent upgrades'
                                                selected={form.agent_auto_upgrade_enabled}
                                                onChange={(enabled) =>
                                                    updateForm({
                                                        ...form,
                                                        agent_auto_upgrade_enabled: enabled,
                                                    })
                                                }
                                            />
                                        </ContentCard>
                                        <ContentCard
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <ListTodo
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-muted'
                                                    />
                                                    History retention
                                                </span>
                                            }
                                        >
                                            <div className='grid gap-5 sm:grid-cols-2'>
                                                <FormField
                                                    htmlFor='job-history-days'
                                                    label='Job history (days)'
                                                    hint={
                                                        "Completed and failed jobs older than this number of days are automatically deleted. Running jobs and each site's currently active deployment are always kept."
                                                    }
                                                >
                                                    <Input
                                                        id='job-history-days'
                                                        max={3650}
                                                        min={7}
                                                        required
                                                        type='number'
                                                        value={String(
                                                            form.job_retention.history_days
                                                        )}
                                                        variant='secondary'
                                                        onChange={(event) =>
                                                            updateForm({
                                                                ...form,
                                                                job_retention: {
                                                                    ...form.job_retention,
                                                                    history_days: Number(
                                                                        event.target.value
                                                                    ),
                                                                },
                                                            })
                                                        }
                                                    />
                                                </FormField>
                                                <FormField
                                                    htmlFor='config-versions-per-site'
                                                    label='Minimum versions per site'
                                                    hint='Always keep at least this many recent configuration versions per site, even after older job history is deleted. Active and rollback-eligible versions are never removed.'
                                                >
                                                    <Input
                                                        id='config-versions-per-site'
                                                        max={1000}
                                                        min={2}
                                                        required
                                                        type='number'
                                                        value={String(
                                                            form.job_retention.versions_per_site
                                                        )}
                                                        variant='secondary'
                                                        onChange={(event) =>
                                                            updateForm({
                                                                ...form,
                                                                job_retention: {
                                                                    ...form.job_retention,
                                                                    versions_per_site: Number(
                                                                        event.target.value
                                                                    ),
                                                                },
                                                            })
                                                        }
                                                    />
                                                </FormField>
                                            </div>
                                            <p className='mt-5 border-t border-border pt-4 text-xs leading-5 text-muted'>
                                                Old records are cleaned up automatically every hour.
                                                Changes take effect immediately without restarting.
                                            </p>
                                        </ContentCard>
                                    </div>
                                )}

                                {tab === 'providers' && (
                                    <ContentCard
                                        action={
                                            <Button
                                                size='sm'
                                                type='button'
                                                variant='primary'
                                                onPress={() => openProviderDialog(null)}
                                            >
                                                <Plus aria-hidden='true' className='h-4 w-4' />
                                                Add provider
                                            </Button>
                                        }
                                        noPadding
                                        title={
                                            <span className='flex items-center gap-2'>
                                                <KeyRound
                                                    aria-hidden='true'
                                                    className='h-4 w-4 text-muted'
                                                />
                                                OAuth 2.0 and OpenID Connect providers
                                            </span>
                                        }
                                    >
                                        {form.authentication.providers.length === 0 ? (
                                            <div className='flex min-h-48 flex-col items-center justify-center px-6 py-10 text-center'>
                                                <KeyRound
                                                    aria-hidden='true'
                                                    className='h-8 w-8 text-muted'
                                                />
                                                <div className='mt-3 text-sm font-medium'>
                                                    No providers configured
                                                </div>
                                                <p className='mt-1 max-w-sm text-xs leading-5 text-muted'>
                                                    Add an OAuth 2.0 or OpenID Connect provider to
                                                    enable single sign-on (SSO) on the login page.
                                                </p>
                                            </div>
                                        ) : (
                                            <div className='divide-y divide-border'>
                                                {form.authentication.providers.map((provider) => (
                                                    <div
                                                        className='flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between'
                                                        key={provider.id}
                                                    >
                                                        <div className='min-w-0'>
                                                            <div className='flex flex-wrap items-center gap-2'>
                                                                <span className='truncate text-sm font-semibold'>
                                                                    {provider.provider_name}
                                                                </span>
                                                                <span
                                                                    className={`rounded-md border px-1.5 py-0.5 text-[11px] font-medium ${provider.enabled ? 'border-success/30 bg-success/10 text-success' : 'border-border bg-surface-secondary text-muted'}`}
                                                                >
                                                                    {provider.enabled
                                                                        ? 'Enabled'
                                                                        : 'Disabled'}
                                                                </span>
                                                            </div>
                                                            <p className='mt-1 truncate text-xs text-muted'>
                                                                {providerPresetLabel(provider)} (
                                                                {provider.type}) ·{' '}
                                                                {provider.client_id
                                                                    ? `Client ID: ${provider.client_id}`
                                                                    : 'Client ID missing'}
                                                            </p>
                                                        </div>
                                                        <div className='flex shrink-0 items-center gap-2'>
                                                            <ToggleSwitch
                                                                isSelected={provider.enabled}
                                                                label={`Enable ${provider.provider_name}`}
                                                                onChange={(enabled) =>
                                                                    updateForm({
                                                                        ...form,
                                                                        authentication: {
                                                                            ...form.authentication,
                                                                            providers:
                                                                                form.authentication.providers.map(
                                                                                    (item) =>
                                                                                        item.id ===
                                                                                        provider.id
                                                                                            ? {
                                                                                                  ...item,
                                                                                                  enabled,
                                                                                              }
                                                                                            : item
                                                                                ),
                                                                        },
                                                                    })
                                                                }
                                                            />
                                                            <Tooltip>
                                                                <Tooltip.Trigger>
                                                                    <Button
                                                                        isIconOnly
                                                                        aria-label={`Edit ${provider.provider_name}`}
                                                                        size='sm'
                                                                        type='button'
                                                                        variant='ghost'
                                                                        onPress={() =>
                                                                            openProviderDialog(
                                                                                provider
                                                                            )
                                                                        }
                                                                    >
                                                                        <Pencil
                                                                            aria-hidden='true'
                                                                            className='h-4 w-4'
                                                                        />
                                                                    </Button>
                                                                </Tooltip.Trigger>
                                                                <Tooltip.Content>
                                                                    Edit provider
                                                                </Tooltip.Content>
                                                            </Tooltip>
                                                            <Tooltip>
                                                                <Tooltip.Trigger>
                                                                    <Button
                                                                        isIconOnly
                                                                        aria-label={`Delete ${provider.provider_name}`}
                                                                        className='text-danger'
                                                                        size='sm'
                                                                        type='button'
                                                                        variant='ghost'
                                                                        onPress={() =>
                                                                            setPendingDeleteProvider(
                                                                                provider
                                                                            )
                                                                        }
                                                                    >
                                                                        <Trash2
                                                                            aria-hidden='true'
                                                                            className='h-4 w-4'
                                                                        />
                                                                    </Button>
                                                                </Tooltip.Trigger>
                                                                <Tooltip.Content>
                                                                    Delete provider
                                                                </Tooltip.Content>
                                                            </Tooltip>
                                                        </div>
                                                    </div>
                                                ))}
                                            </div>
                                        )}
                                    </ContentCard>
                                )}

                                {dirty && (
                                    <div className='sticky bottom-4 flex flex-col gap-3 rounded-xl border border-border bg-surface px-4 py-3 shadow-lg sm:flex-row sm:items-center sm:justify-between'>
                                        <div className='flex min-w-0 items-center gap-2 text-xs text-muted'>
                                            {restartAffected && (
                                                <AlertTriangle
                                                    aria-hidden='true'
                                                    className='mt-0.5 h-4 w-4 shrink-0 text-warning'
                                                />
                                            )}
                                            {restartAffected
                                                ? 'Saving changes to Connectivity or Client IP resolution will restart the control plane.'
                                                : 'You have unsaved changes.'}
                                        </div>
                                        <Button
                                            className='shrink-0'
                                            isDisabled={
                                                saving ||
                                                !retentionValid ||
                                                !form.agent_gateway_public_address.trim()
                                            }
                                            type='submit'
                                            variant='primary'
                                        >
                                            <Save aria-hidden='true' className='h-4 w-4' />
                                            {saving ? 'Saving…' : 'Save changes'}
                                        </Button>
                                    </div>
                                )}
                            </form>
                        ))}
                </div>
            </div>

            {settingsTab && form && (
                <AdminAuthProviderDialog
                    clientSecret={
                        editingProvider ? (providerSecrets[editingProvider.id] ?? '') : ''
                    }
                    defaultRedirectURL={`${window.location.origin}/api/v1/auth/providers/callback`}
                    isOpen={providerDialogOpen}
                    provider={editingProvider}
                    requireTOTP={form.authentication.require_totp}
                    onClose={() => {
                        setProviderDialogOpen(false);
                        setEditingProvider(null);
                    }}
                    onSave={applyProvider}
                />
            )}

            <ConfirmDialog
                clusterContext='none'
                confirmLabel='Delete'
                danger
                description={
                    pendingDeleteProvider
                        ? `Delete the ${pendingDeleteProvider.provider_name} provider?`
                        : undefined
                }
                isOpen={pendingDeleteProvider !== null}
                title='Delete provider?'
                onConfirm={() => {
                    const provider = pendingDeleteProvider;
                    setPendingDeleteProvider(null);
                    if (provider) deleteProvider(provider);
                }}
                onOpenChange={(open) => {
                    if (!open) setPendingDeleteProvider(null);
                }}
            />
        </div>
    );
}
