import type {
    CachePolicy,
    Certificate,
    ClusterCachePolicy,
    ClusterChoice,
    CompressionPolicy,
    DeliveryPolicy,
    DistributionItem,
    MonitoringOverview,
    SecurityPolicy,
    SiteDetails,
    SiteListenerConfig,
    TrafficPoint,
    WAFDSLRequest,
} from '@/api';
import type { DonutSlice } from '@/components/DonutChart.tsx';

import { Button, buttonVariants, Input, TextArea, toast } from '@heroui/react';
import {
    ArrowLeft,
    Cloud,
    Globe2,
    RadioTower,
    Rocket,
    Save,
    ShieldCheck,
    Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import {
    ApiError,
    analyticsApi,
    certificatesApi,
    clusterApi,
    clustersApi,
    dnsApi,
    publishApi,
    sitesApi,
} from '@/api';
import { ConfirmDialog } from '@/components/ConfirmDialog.tsx';
import { ContentCard } from '@/components/ContentCard.tsx';
import { chartColors } from '@/components/chartColors.ts';
import { DonutChart } from '@/components/DonutChart.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';
import { GeoTrafficPanel } from '@/components/GeoTrafficPanel.tsx';
import { GuardedLink } from '@/components/GuardedLink.tsx';
import { LoadingSurface } from '@/components/LoadingSurface.tsx';
import {
    type OriginFormItem,
    OriginServersEditor,
    originDrafts,
    serializeOrigins,
} from '@/components/OriginServersEditor.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { RankingBars } from '@/components/RankingBars.tsx';
import { SearchableMultiAddField } from '@/components/SearchableMultiAddField.tsx';
import { SelectField } from '@/components/SelectField.tsx';
import { SettingsActionBar } from '@/components/SettingsActionBar.tsx';
import { SiteCachePurge } from '@/components/SiteCachePurge.tsx';
import { SiteCacheRules } from '@/components/SiteCacheRules.tsx';
import { SiteClientIPSettings } from '@/components/SiteClientIPSettings.tsx';
import { SiteCompressionSettings } from '@/components/SiteCompressionSettings.tsx';
import { SiteDeliverySettings } from '@/components/SiteDeliverySettings.tsx';
import { SiteDevelopmentMode } from '@/components/SiteDevelopmentMode.tsx';
import { SiteSecuritySettings } from '@/components/SiteSecuritySettings.tsx';
import { TimeSeriesChart } from '@/components/TimeSeriesChart.tsx';
import { ToggleSwitch } from '@/components/ToggleSwitch.tsx';
import { useAutoRefresh } from '@/hooks/useAutoRefresh.ts';
import { useCluster } from '@/hooks/useCluster.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import { SiteAccessLogsView } from '@/pages/SitesAccessLogs.tsx';
import {
    countryNames,
    type DetailTab,
    formatBandwidth,
    formatBytes,
    loadErrorMessage,
    Metric,
    type Period,
    RankingTable,
    SectionHeader,
    type SettingsPage,
    setsEqual,
    settingsNav,
    settingsPages,
    tabs,
    toSlices,
    trafficOf,
    valuesEqual,
    withSecurityEditorIDs,
} from '@/pages/site-detail/ui.tsx';
import { defaultDeliveryPolicy, normalizeDeliveryPolicy } from '@/utils/delivery.ts';
import { canManageCluster, canOperateCluster } from '@/utils/rbac.ts';
import { percentile } from '@/utils/statistics.ts';
import { fillTrafficSeries } from '@/utils/timeseries.ts';

export default function SiteDetail() {
    const navigate = useNavigate();
    const { siteId = '', '*': detailPath = '' } = useParams();
    const { clusterId, clusters: availableClusters, ready, setClusterId } = useCluster();
    const clusterRole = availableClusters.find((cluster) => cluster.id === clusterId)?.role;
    const canOperate = canOperateCluster(clusterRole);
    const canManage = canManageCluster(clusterRole);
    const api = useMemo(() => sitesApi(clusterId), [clusterId]);
    const analytics = useMemo(() => analyticsApi(clusterId), [clusterId]);
    const publishing = useMemo(() => publishApi(clusterId), [clusterId]);
    const certificateApi = useMemo(() => certificatesApi(clusterId), [clusterId]);
    const clusterPolicy = useMemo(() => clusterApi(clusterId), [clusterId]);
    const dns = useMemo(() => dnsApi(clusterId), [clusterId]);
    const renderSecurityDSL = useCallback(
        (request: WAFDSLRequest) => api.renderSecurityDSL(siteId, request),
        [api, siteId]
    );
    const validateSecurityDSL = useCallback(
        (request: WAFDSLRequest) => api.validateSecurityDSL(siteId, request),
        [api, siteId]
    );
    const parts = detailPath.split('/').filter(Boolean);
    const requestedTab = parts[0] || 'overview';
    const tab: DetailTab =
        tabs.some((item) => item.id === requestedTab) &&
        (requestedTab !== 'settings' || !ready || canOperate)
            ? (requestedTab as DetailTab)
            : 'overview';
    const requestedSettings = parts[1] === 'cache-rules' ? 'cache' : parts[1] || 'basic';
    const settingsPage: SettingsPage = settingsPages.some((item) => item.id === requestedSettings)
        ? (requestedSettings as SettingsPage)
        : 'basic';
    const canonicalDetailPath = tab === 'settings' ? `settings/${settingsPage}` : tab;
    const visibleTabs = !ready || canOperate ? tabs : tabs.filter((item) => item.id !== 'settings');
    const previousDetailPathRef = useRef(detailPath);

    const [site, setSite] = useState<SiteDetails | null>(null);
    const [deleteSiteOpen, setDeleteSiteOpen] = useState(false);
    const [publishSiteOpen, setPublishSiteOpen] = useState(false);
    const [listener, setListener] = useState<SiteListenerConfig>({});
    const [cache, setCache] = useState<CachePolicy>({});
    const [compression, setCompression] = useState<CompressionPolicy>({});
    const [delivery, setDelivery] = useState<DeliveryPolicy>(defaultDeliveryPolicy);
    const [security, setSecurity] = useState<SecurityPolicy>({
        waf: {
            enabled: true,
            trusted_proxy_chain: false,
            trusted_proxies: [],
            rule_sets: [],
        },
    });
    const [clusterWAFSummary, setClusterWAFSummary] = useState<{
        enabled: boolean;
        ruleSets: number;
        activeRules: number;
    } | null>(null);
    const [clusterCachePolicy, setClusterCachePolicy] = useState<ClusterCachePolicy | null>(null);
    const [clusters, setClusters] = useState<ClusterChoice[]>([]);
    const [certificates, setCertificates] = useState<Certificate[]>([]);
    const [certificateIds, setCertificateIds] = useState<Set<string>>(new Set());
    const [cnameTarget, setCnameTarget] = useState('');
    const [overview, setOverview] = useState<MonitoringOverview | null>(null);
    const [traffic24h, setTraffic24h] = useState<TrafficPoint[]>([]);
    const [traffic30d, setTraffic30d] = useState<TrafficPoint[]>([]);
    const [period, setPeriod] = useState<Period>('24h');
    const [domains, setDomains] = useState<DistributionItem[]>([]);
    const [extensions, setExtensions] = useState<DistributionItem[]>([]);
    const [hostnames, setHostnames] = useState<DistributionItem[]>([]);
    const [statuses, setStatuses] = useState<DistributionItem[]>([]);
    const [methods, setMethods] = useState<DistributionItem[]>([]);
    const [paths, setPaths] = useState<DistributionItem[]>([]);
    const [ipsRequests, setIpsRequests] = useState<DistributionItem[]>([]);
    const [ipsTraffic, setIpsTraffic] = useState<DistributionItem[]>([]);
    const [countries, setCountries] = useState<DistributionItem[]>([]);
    const [countryRequests, setCountryRequests] = useState<DistributionItem[]>([]);
    const [countryTraffic, setCountryTraffic] = useState<DistributionItem[]>([]);
    const [ispRequests, setISPRequests] = useState<DistributionItem[]>([]);
    const [ispTraffic, setISPTraffic] = useState<DistributionItem[]>([]);
    const [loading, setLoading] = useState(true);
    const [monitoringLoading, setMonitoringLoading] = useState(false);
    const [audienceLoading, setAudienceLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [publishingSite, setPublishingSite] = useState(false);
    const [error, setError] = useState('');
    const [message, setMessage] = useState('');
    const [name, setName] = useState('');
    const [targetCluster, setTargetCluster] = useState('');
    const [domainText, setDomainText] = useState('');
    const [origins, setOrigins] = useState<OriginFormItem[]>([]);
    const savedListenerRef = useRef(listener);
    const savedCacheRef = useRef(cache);
    const savedCompressionRef = useRef(compression);
    const savedDeliveryRef = useRef(delivery);
    const savedSecurityRef = useRef(security);

    const loadBase = useCallback(async () => {
        if (!clusterId || !siteId) return;
        setLoading(true);
        try {
            const siteData = await api.get(siteId);
            setSite(siteData);
            setCertificateIds(new Set(siteData.certificate_ids));
            setName(siteData.name);
            setTargetCluster(siteData.cluster_id);
            setDomainText(siteData.domains.join('\n'));
            setOrigins(originDrafts(siteData.origins));

            const [
                listenerResult,
                cacheResult,
                compressionResult,
                deliveryResult,
                securityResult,
                clusterResult,
                dnsResult,
                certificateResult,
                clusterSecurityResult,
                clusterCacheResult,
            ] = await Promise.allSettled([
                api.getListener(siteId),
                api.getCache(siteId),
                api.getCompression(siteId),
                api.getDelivery(siteId),
                api.getSecurity(siteId),
                clustersApi.list(),
                dns.config(),
                certificateApi.list(),
                clusterPolicy.security(),
                clusterPolicy.cacheRules(),
            ]);

            const failures: string[] = [];
            if (listenerResult.status === 'fulfilled') {
                savedListenerRef.current = listenerResult.value;
                setListener(listenerResult.value);
            } else failures.push(`listener: ${loadErrorMessage(listenerResult.reason)}`);
            if (cacheResult.status === 'fulfilled') {
                savedCacheRef.current = cacheResult.value;
                setCache(cacheResult.value);
            } else failures.push(`cache: ${loadErrorMessage(cacheResult.reason)}`);
            if (compressionResult.status === 'fulfilled') {
                savedCompressionRef.current = compressionResult.value;
                setCompression(compressionResult.value);
            } else failures.push(`compression: ${loadErrorMessage(compressionResult.reason)}`);
            if (deliveryResult.status === 'fulfilled') {
                const savedDelivery = normalizeDeliveryPolicy(deliveryResult.value);
                savedDeliveryRef.current = savedDelivery;
                setDelivery(savedDelivery);
            } else failures.push(`delivery: ${loadErrorMessage(deliveryResult.reason)}`);
            if (securityResult.status === 'fulfilled') {
                const savedSecurity = withSecurityEditorIDs(securityResult.value);
                savedSecurityRef.current = savedSecurity;
                setSecurity(savedSecurity);
            } else failures.push(`security: ${loadErrorMessage(securityResult.reason)}`);
            if (clusterResult.status === 'fulfilled') setClusters(clusterResult.value.clusters);
            else failures.push(`clusters: ${loadErrorMessage(clusterResult.reason)}`);
            if (dnsResult.status === 'fulfilled')
                setCnameTarget(dnsResult.value.primary_hostname || '');
            else failures.push(`DNS: ${loadErrorMessage(dnsResult.reason)}`);
            if (certificateResult.status === 'fulfilled') setCertificates(certificateResult.value);
            else failures.push(`certificates: ${loadErrorMessage(certificateResult.reason)}`);
            if (clusterSecurityResult.status === 'fulfilled') {
                const waf = clusterSecurityResult.value.waf;
                const activeRules = waf.rule_sets.reduce(
                    (sum, set) =>
                        sum + (set.enabled ? set.rules.filter((rule) => rule.enabled).length : 0),
                    0
                );
                setClusterWAFSummary({
                    enabled: waf.enabled,
                    ruleSets: waf.rule_sets.length,
                    activeRules,
                });
            }
            if (clusterCacheResult.status === 'fulfilled') {
                setClusterCachePolicy({
                    ...clusterCacheResult.value,
                    rules: clusterCacheResult.value.rules ?? [],
                });
            }

            setError(
                failures.length > 0
                    ? `Site loaded, but some settings are unavailable: ${failures.join('; ')}`
                    : ''
            );
        } catch (loadError) {
            setError(loadError instanceof ApiError ? loadError.message : 'Failed to load site');
        } finally {
            setLoading(false);
        }
    }, [api, certificateApi, clusterId, clusterPolicy, dns, siteId]);

    const loadOverview = useCallback(
        async (signal?: AbortSignal, background = false) => {
            if (!clusterId || !siteId) return;
            if (!background) {
                setMonitoringLoading(true);
            }
            const params = { site_id: siteId, period, limit: 10 } as const;
            const requestConfig = { signal, skipGlobalLoading: background };
            try {
                const [
                    overviewData,
                    h24,
                    d30,
                    domainData,
                    extensionData,
                    hostnameData,
                    statusData,
                    methodData,
                    pathData,
                    ipRequestData,
                    ipTrafficData,
                    countryData,
                ] = await Promise.all([
                    analytics.overview({ site_id: siteId }, requestConfig),
                    analytics.traffic({ site_id: siteId, period: '24h' }, requestConfig),
                    analytics.traffic({ site_id: siteId, period: '30d' }, requestConfig),
                    analytics.rankings('domain', { ...params, sort: 'requests' }, requestConfig),
                    analytics.distributions(
                        'extension',
                        { ...params, sort: 'requests' },
                        requestConfig
                    ),
                    analytics.distributions(
                        'hostname',
                        { ...params, sort: 'requests' },
                        requestConfig
                    ),
                    analytics.distributions(
                        'status',
                        { ...params, sort: 'requests' },
                        requestConfig
                    ),
                    analytics.distributions(
                        'method',
                        { ...params, sort: 'requests' },
                        requestConfig
                    ),
                    analytics.rankings('path', { ...params, sort: 'requests' }, requestConfig),
                    analytics.rankings('ip', { ...params, sort: 'requests' }, requestConfig),
                    analytics.rankings('ip', { ...params, sort: 'traffic' }, requestConfig),
                    analytics.rankings(
                        'country',
                        {
                            site_id: siteId,
                            period,
                            sort: 'traffic',
                            limit: 100,
                        },
                        requestConfig
                    ),
                ]);
                setOverview(overviewData);
                setTraffic24h(h24.series);
                setTraffic30d(d30.series);
                setDomains(domainData);
                setExtensions(extensionData);
                setHostnames(hostnameData);
                setStatuses(statusData);
                setMethods(methodData);
                setPaths(pathData);
                setIpsRequests(ipRequestData);
                setIpsTraffic(ipTrafficData);
                setCountries(countryData);
                setError('');
            } catch (loadError) {
                setError(
                    loadError instanceof ApiError ? loadError.message : 'Failed to load analytics'
                );
            } finally {
                if (!background) {
                    setMonitoringLoading(false);
                }
            }
        },
        [analytics, clusterId, period, siteId]
    );

    const loadAudience = useCallback(
        async (signal?: AbortSignal, background = false) => {
            if (!clusterId || !siteId) return;
            if (!background) {
                setAudienceLoading(true);
            }
            const params = { site_id: siteId, period, limit: 500 } as const;
            const requestConfig = { signal, skipGlobalLoading: background };
            try {
                const [countryRequestData, countryTrafficData, ispRequestData, ispTrafficData] =
                    await Promise.all([
                        analytics.rankings(
                            'country',
                            { ...params, sort: 'requests' },
                            requestConfig
                        ),
                        analytics.rankings(
                            'country',
                            { ...params, sort: 'traffic' },
                            requestConfig
                        ),
                        analytics.rankings('isp', { ...params, sort: 'requests' }, requestConfig),
                        analytics.rankings('isp', { ...params, sort: 'traffic' }, requestConfig),
                    ]);
                setCountryRequests(countryRequestData.filter((item) => item.value));
                setCountryTraffic(countryTrafficData.filter((item) => item.value));
                setISPRequests(ispRequestData.filter((item) => item.value));
                setISPTraffic(ispTrafficData.filter((item) => item.value));
                setError('');
            } catch (loadError) {
                setError(
                    loadError instanceof ApiError
                        ? loadError.message
                        : 'Failed to load audience data'
                );
            } finally {
                if (!background) {
                    setAudienceLoading(false);
                }
            }
        },
        [analytics, clusterId, period, siteId]
    );

    useEffect(() => {
        void loadBase();
    }, [loadBase]);
    const loadSiteOverview = useCallback(
        async (signal?: AbortSignal, background = false) => {
            if (!siteId) return;
            try {
                const [siteData] = await Promise.all([
                    api.get(siteId, { signal, skipGlobalLoading: background }),
                    loadOverview(signal, background),
                ]);
                setSite(siteData);
            } catch (overviewError) {
                setError(
                    overviewError instanceof ApiError
                        ? overviewError.message
                        : 'Failed to refresh site overview'
                );
            }
        },
        [api, loadOverview, siteId]
    );

    useAutoRefresh(loadSiteOverview, tab === 'overview' && Boolean(clusterId && siteId));
    useAutoRefresh(loadAudience, tab === 'audience' && Boolean(clusterId && siteId));

    useEffect(() => {
        if (!siteId || detailPath === canonicalDetailPath) return;
        navigate(`/sites/${siteId}/${canonicalDetailPath}`, { replace: true });
    }, [canonicalDetailPath, detailPath, navigate, siteId]);

    useLayoutEffect(() => {
        previousDetailPathRef.current = detailPath;
    }, [detailPath]);

    const runSave = async (action: () => Promise<void>, success: string) => {
        setSaving(true);
        setError('');
        setMessage('');
        try {
            await action();
            setMessage(success);
            toast.success(success);
        } catch (saveError) {
            setError(saveError instanceof ApiError ? saveError.message : 'Failed to save settings');
        } finally {
            setSaving(false);
        }
    };
    const updateSite = async (payload: Parameters<typeof api.update>[1]) => {
        const sourceCluster = clusterId;
        const updated = await api.update(siteId, payload);
        if (updated.cluster_id !== sourceCluster) {
            await setClusterId(updated.cluster_id);
        }
        setSite(updated);
        setName(updated.name);
        setTargetCluster(updated.cluster_id);
        setCertificateIds(new Set(updated.certificate_ids));
        setDomainText(updated.domains.join('\n'));
        setOrigins(originDrafts(updated.origins));
    };

    const saveListener = () =>
        runSave(async () => {
            const result = await api.updateListener(siteId, listener);
            savedListenerRef.current = result.listener;
            setListener(result.listener);
        }, 'Listener settings saved. Changes are being published to edge nodes.');
    const saveHTTPS = () =>
        runSave(async () => {
            const [updated, result] = await Promise.all([
                api.update(siteId, { certificate_ids: Array.from(certificateIds) }),
                api.updateListener(siteId, listener),
            ]);
            setSite(updated);
            setCertificateIds(new Set(updated.certificate_ids));
            savedListenerRef.current = result.listener;
            setListener(result.listener);
        }, 'HTTPS settings saved. Changes are being published to edge nodes.');
    const saveCache = () =>
        runSave(async () => {
            const result = await api.updateCache(siteId, cache);
            savedCacheRef.current = result.cache;
            setCache(result.cache);
        }, 'Cache settings saved. Changes are being published to edge nodes.');
    const toggleDevMode = () => {
        const enabling = !(cache.dev_mode ?? false);
        return runSave(
            async () => {
                const result = await api.updateCache(siteId, {
                    ...savedCacheRef.current,
                    dev_mode: enabling,
                });
                savedCacheRef.current = result.cache;
                setCache((current) => ({ ...current, dev_mode: result.cache.dev_mode }));
            },
            enabling
                ? 'Development mode enabled. All requests bypass the cache.'
                : 'Development mode disabled. Cache behavior restored.'
        );
    };
    const saveCompression = () =>
        runSave(async () => {
            const result = await api.updateCompression(siteId, compression);
            savedCompressionRef.current = result.compression;
            setCompression(result.compression);
        }, 'Compression settings saved. Changes are being published to edge nodes.');
    const saveDelivery = () =>
        runSave(async () => {
            const result = await api.updateDelivery(siteId, delivery);
            const savedDelivery = normalizeDeliveryPolicy(result.delivery);
            savedDeliveryRef.current = savedDelivery;
            setDelivery(savedDelivery);
        }, 'Delivery settings saved. Changes are being published to edge nodes.');
    const saveSecurity = () =>
        runSave(async () => {
            const result = await api.updateSecurity(siteId, security);
            const savedSecurity = withSecurityEditorIDs({ waf: result.waf });
            savedSecurityRef.current = savedSecurity;
            setSecurity(savedSecurity);
        }, 'Security settings saved. Changes are being published to edge nodes.');
    const saveBasic = () =>
        runSave(async () => {
            if (clientIPDirty) {
                const result = await api.updateSecurity(siteId, security);
                const savedSecurity = withSecurityEditorIDs({ waf: result.waf });
                savedSecurityRef.current = savedSecurity;
                setSecurity(savedSecurity);
            }
            if (basicDirty) {
                await updateSite({
                    name: name.trim(),
                    cluster_id: targetCluster,
                });
            }
        }, 'Basic settings saved.');
    const publish = async () => {
        setPublishingSite(true);
        setError('');
        try {
            await publishing.enqueueSite(siteId);
            toast.success('Publish started. Opening Jobs…');
            navigate('/jobs?kind=PUBLISH');
        } catch (publishError) {
            setError(publishError instanceof ApiError ? publishError.message : 'Failed to publish');
        } finally {
            setPublishingSite(false);
        }
    };
    const deleteSite = async () => {
        if (!site) return;
        await runSave(async () => {
            await api.delete(siteId);
            navigate('/sites');
        }, 'Site deleted.');
    };

    const chartTraffic =
        period === '24h'
            ? fillTrafficSeries(traffic24h, '24h')
            : fillTrafficSeries(traffic30d, '30d');
    const bucketSeconds = period === '24h' ? 3600 : 86400;
    const bandwidthChart = chartTraffic.map((point) => ({
        bucket: point.bucket,
        values: { bandwidth: trafficOf(point) / bucketSeconds },
    }));
    const bandwidthP95 = percentile(
        bandwidthChart.map((point) => point.values.bandwidth),
        0.95
    );
    const trafficChart = chartTraffic.map((point) => ({
        bucket: point.bucket,
        values: {
            traffic: point.ingress_bytes + point.egress_bytes,
            cache: point.cache_egress_bytes,
        },
    }));
    const requestChart = chartTraffic.map((point) => ({
        bucket: point.bucket,
        values: { requests: point.requests },
    }));
    const certificateOptions = useMemo(
        () =>
            certificates.map((certificate) => ({
                id: certificate.id,
                name: certificate.name,
                detail: certificate.expires_at
                    ? `Expires ${new Date(certificate.expires_at).toLocaleDateString()}`
                    : undefined,
            })),
        [certificates]
    );
    const basicDirty = Boolean(site && (name !== site.name || targetCluster !== site.cluster_id));
    const domainsDirty = Boolean(site && domainText !== site.domains.join('\n'));
    const originPayload = serializeOrigins(origins);
    const originsDirty = Boolean(site && !valuesEqual(originPayload, site.origins));
    const listenerDirty = !valuesEqual(listener, savedListenerRef.current);
    const certificateIdsDirty = Boolean(
        site && !setsEqual(certificateIds, new Set(site.certificate_ids))
    );
    const cacheDirty = !valuesEqual(cache, savedCacheRef.current);
    const compressionDirty = !valuesEqual(compression, savedCompressionRef.current);
    const deliveryDirty = !valuesEqual(delivery, savedDeliveryRef.current);
    const clientIPDirty = !valuesEqual(
        {
            trusted_proxy_chain: security.waf.trusted_proxy_chain,
            trusted_proxies: security.waf.trusted_proxies,
        },
        {
            trusted_proxy_chain: savedSecurityRef.current.waf.trusted_proxy_chain,
            trusted_proxies: savedSecurityRef.current.waf.trusted_proxies,
        }
    );
    const securityRulesDirty = !valuesEqual(
        {
            enabled: security.waf.enabled,
            body_inspect_limit_bytes: security.waf.body_inspect_limit_bytes,
            body_over_limit_action: security.waf.body_over_limit_action,
            rule_sets: security.waf.rule_sets,
        },
        {
            enabled: savedSecurityRef.current.waf.enabled,
            body_inspect_limit_bytes: savedSecurityRef.current.waf.body_inspect_limit_bytes,
            body_over_limit_action: savedSecurityRef.current.waf.body_over_limit_action,
            rule_sets: savedSecurityRef.current.waf.rule_sets,
        }
    );
    const clientIPValid =
        !security.waf.trusted_proxy_chain ||
        security.waf.trusted_proxies.some((network) => network.trim());
    const anyDirty =
        basicDirty ||
        domainsDirty ||
        originsDirty ||
        listenerDirty ||
        certificateIdsDirty ||
        cacheDirty ||
        compressionDirty ||
        deliveryDirty ||
        clientIPDirty ||
        securityRulesDirty;
    const discardAllChanges = () => {
        if (site) {
            setName(site.name);
            setTargetCluster(site.cluster_id);
            setDomainText(site.domains.join('\n'));
            setCertificateIds(new Set(site.certificate_ids));
            setOrigins(originDrafts(site.origins));
        }
        setListener(savedListenerRef.current);
        setCache(savedCacheRef.current);
        setCompression(savedCompressionRef.current);
        setDelivery(savedDeliveryRef.current);
        setSecurity(savedSecurityRef.current);
    };
    useUnsavedChanges(anyDirty, `site-policy-${siteId}`, discardAllChanges);
    const currentClusterName =
        availableClusters.find((cluster) => cluster.id === clusterId)?.name || clusterId;
    const enteringDataTab =
        previousDetailPathRef.current !== detailPath && (tab === 'overview' || tab === 'audience');
    const tabContentLoading =
        enteringDataTab ||
        (tab === 'overview'
            ? monitoringLoading
            : tab === 'audience'
              ? audienceLoading
              : tab === 'settings'
                ? saving
                : false);

    if (!clusterId) return <FormError message='Select a cluster to view this site.' />;

    return (
        <div className='space-y-6'>
            <nav aria-label='Breadcrumb' className='flex flex-wrap items-center gap-2 text-sm'>
                <GuardedLink className='text-muted hover:text-foreground' to='/sites'>
                    Sites
                </GuardedLink>
                <span className='text-muted'>/</span>
                <GuardedLink
                    className='text-muted hover:text-foreground'
                    to={`/sites/${siteId}/overview`}
                >
                    {site?.name || siteId}
                </GuardedLink>
                <span className='text-muted'>/</span>
                <span className='font-medium'>{tabs.find((item) => item.id === tab)?.label}</span>
                {tab === 'settings' && (
                    <>
                        <span className='text-muted'>/</span>
                        <span className='font-medium'>
                            {settingsPages.find((item) => item.id === settingsPage)?.label}
                        </span>
                    </>
                )}
            </nav>
            <PageHeader
                actions={
                    <GuardedLink className={buttonVariants({ variant: 'ghost' })} to='/sites'>
                        <ArrowLeft aria-hidden='true' className='mr-1.5 h-4 w-4' />
                        Back to sites
                    </GuardedLink>
                }
                subtitle={site?.domains.join(', ') || 'Site delivery and traffic management.'}
                title={site?.name || 'Site details'}
            >
                {canOperate && (
                    <Button isDisabled={publishingSite} onPress={() => setPublishSiteOpen(true)}>
                        <Rocket aria-hidden='true' className='mr-2 h-4 w-4' />
                        {publishingSite ? 'Publishing…' : 'Publish'}
                    </Button>
                )}
            </PageHeader>
            {error && <FormError message={error} />}
            {message && (
                <div className='rounded-lg border border-success/20 bg-success/10 px-4 py-3 text-sm text-success'>
                    {message}
                </div>
            )}
            {loading || !ready ? (
                <ContentCard className='p-10 text-center text-sm text-muted'>
                    Loading site…
                </ContentCard>
            ) : (
                site && (
                    <>
                        <div className='flex w-fit items-center gap-1 overflow-x-auto rounded-xl bg-surface p-1'>
                            {visibleTabs.map((item) => {
                                const Icon = item.icon;
                                return (
                                    <GuardedLink
                                        className={`flex shrink-0 items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${tab === item.id ? 'bg-surface-secondary shadow-sm' : 'text-muted hover:text-foreground'}`}
                                        key={item.id}
                                        to={`/sites/${siteId}/${item.id === 'settings' ? `settings/${settingsPage}` : item.id}`}
                                    >
                                        <Icon aria-hidden='true' className='h-4 w-4' />
                                        {item.label}
                                    </GuardedLink>
                                );
                            })}
                        </div>
                        <LoadingSurface
                            key={canonicalDetailPath}
                            className='min-h-40'
                            isLoading={tabContentLoading}
                            label={`Loading ${tab}`}
                        >
                            {tab === 'overview' && (
                                <div className='space-y-4'>
                                    <ContentCard noPadding>
                                        <div className='grid sm:grid-cols-2 xl:grid-cols-5'>
                                            <Metric
                                                label='Current bandwidth'
                                                value={formatBandwidth(
                                                    overview?.current_bandwidth_bps || 0
                                                )}
                                                note='Latest hourly average'
                                            />
                                            <Metric
                                                label='Peak bandwidth today'
                                                value={formatBandwidth(
                                                    overview?.today_peak_bandwidth_bps || 0
                                                )}
                                            />
                                            <Metric
                                                label='Peak bandwidth this month'
                                                value={formatBandwidth(
                                                    overview?.month_peak_bandwidth_bps || 0
                                                )}
                                            />
                                            <Metric
                                                label='Unique IPs today'
                                                value={(
                                                    overview?.today_unique_ips || 0
                                                ).toLocaleString()}
                                            />
                                            <Metric
                                                label='Traffic today'
                                                value={formatBytes(
                                                    trafficOf(
                                                        overview?.today || {
                                                            ingress_bytes: 0,
                                                            egress_bytes: 0,
                                                        }
                                                    )
                                                )}
                                                note={`${(overview?.today.requests || 0).toLocaleString()} requests`}
                                            />
                                        </div>
                                    </ContentCard>
                                    <div className='flex justify-end'>
                                        <div className='flex rounded-lg bg-surface p-1'>
                                            {(['24h', '30d'] as Period[]).map((value) => (
                                                <button
                                                    className={`rounded-md px-3 py-1.5 text-xs font-semibold ${period === value ? 'bg-surface-secondary shadow-sm' : 'text-muted'}`}
                                                    key={value}
                                                    type='button'
                                                    onClick={() => {
                                                        if (value === period) return;
                                                        setMonitoringLoading(true);
                                                        setPeriod(value);
                                                    }}
                                                >
                                                    {value}
                                                </button>
                                            ))}
                                        </div>
                                    </div>
                                    <div className='grid gap-4 xl:grid-cols-3'>
                                        <ContentCard allowOverflow title='Bandwidth'>
                                            <TimeSeriesChart
                                                ariaLabel={`${period} bandwidth`}
                                                data={bandwidthChart}
                                                series={[
                                                    {
                                                        key: 'bandwidth',
                                                        label: 'Bandwidth',
                                                        color: chartColors.primary,
                                                    },
                                                ]}
                                                referenceLines={
                                                    bandwidthP95 > 0
                                                        ? [
                                                              {
                                                                  value: bandwidthP95,
                                                                  label: 'P95',
                                                                  color: chartColors.warning,
                                                              },
                                                          ]
                                                        : []
                                                }
                                                valueFormatter={formatBandwidth}
                                            />
                                        </ContentCard>
                                        <ContentCard allowOverflow title='Traffic'>
                                            <TimeSeriesChart
                                                ariaLabel={`${period} total and cache traffic`}
                                                data={trafficChart}
                                                series={[
                                                    {
                                                        key: 'traffic',
                                                        label: 'Traffic',
                                                        color: chartColors.primary,
                                                    },
                                                    {
                                                        key: 'cache',
                                                        label: 'Cache traffic',
                                                        color: chartColors.secondary,
                                                    },
                                                ]}
                                                valueFormatter={formatBytes}
                                            />
                                        </ContentCard>
                                        <ContentCard allowOverflow title='Requests'>
                                            <TimeSeriesChart
                                                ariaLabel={`${period} requests`}
                                                data={requestChart}
                                                series={[
                                                    {
                                                        key: 'requests',
                                                        label: 'Requests',
                                                        color: chartColors.primary,
                                                    },
                                                ]}
                                            />
                                        </ContentCard>
                                    </div>
                                    <GeoTrafficPanel
                                        items={countries}
                                        loading={monitoringLoading}
                                        period={period}
                                    />
                                    <div className='grid gap-4 xl:grid-cols-[1.15fr_.85fr]'>
                                        <ContentCard title='Domain ranking'>
                                            <RankingBars items={domains} />
                                        </ContentCard>
                                        <RankingTable
                                            title='Request paths'
                                            label='Path'
                                            items={paths}
                                        />
                                    </div>
                                    <div className='grid gap-4 md:grid-cols-2 xl:grid-cols-4'>
                                        {[
                                            ['File types', toSlices(extensions, 0)],
                                            ['Hostnames', toSlices(hostnames, 1)],
                                            ['Status codes', toSlices(statuses, 2)],
                                            ['Request methods', toSlices(methods, 3)],
                                        ].map(([title, slices]) => (
                                            <ContentCard
                                                className='h-full'
                                                key={title as string}
                                                title={title as string}
                                            >
                                                <DonutChart
                                                    compact
                                                    ariaLabel={title as string}
                                                    slices={slices as DonutSlice[]}
                                                />
                                            </ContentCard>
                                        ))}
                                    </div>
                                    <div className='grid gap-4 xl:grid-cols-2'>
                                        <RankingTable
                                            title='Top client IPs by requests'
                                            label='Client IP'
                                            items={ipsRequests}
                                        />
                                        <RankingTable
                                            title='Top client IPs by traffic'
                                            label='Client IP'
                                            items={ipsTraffic}
                                        />
                                    </div>
                                </div>
                            )}
                            {tab === 'audience' && (
                                <div className='space-y-4'>
                                    <div className='flex flex-col gap-3 border-b border-border pb-4 sm:flex-row sm:items-end sm:justify-between'>
                                        <div>
                                            <h2 className='text-base font-semibold'>
                                                Audience rankings
                                            </h2>
                                            <p className='mt-1 text-sm text-muted'>
                                                Compare request volume and transferred traffic by
                                                visitor country and network provider.
                                            </p>
                                        </div>
                                        <div className='flex w-fit rounded-lg bg-surface p-1'>
                                            {(['24h', '30d'] as Period[]).map((value) => (
                                                <button
                                                    className={`rounded-md px-3 py-1.5 text-xs font-semibold ${period === value ? 'bg-surface-secondary shadow-sm' : 'text-muted'}`}
                                                    key={value}
                                                    type='button'
                                                    onClick={() => {
                                                        if (value === period) return;
                                                        setAudienceLoading(true);
                                                        setPeriod(value);
                                                    }}
                                                >
                                                    {value}
                                                </button>
                                            ))}
                                        </div>
                                    </div>
                                    <div className='grid gap-4 xl:grid-cols-2'>
                                        <RankingTable
                                            scrollable
                                            description='All geolocated countries, ordered by request count.'
                                            formatValue={(code) => {
                                                const normalized = code.toUpperCase();
                                                const name = countryNames.get(normalized);
                                                return name
                                                    ? `${name} (${normalized})`
                                                    : normalized;
                                            }}
                                            items={countryRequests}
                                            label='Country'
                                            limit={500}
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <Globe2
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-accent'
                                                    />
                                                    Countries by requests
                                                </span>
                                            }
                                        />
                                        <RankingTable
                                            scrollable
                                            description='All geolocated countries, ordered by transferred traffic.'
                                            formatValue={(code) => {
                                                const normalized = code.toUpperCase();
                                                const name = countryNames.get(normalized);
                                                return name
                                                    ? `${name} (${normalized})`
                                                    : normalized;
                                            }}
                                            items={countryTraffic}
                                            label='Country'
                                            limit={500}
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <Globe2
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-accent'
                                                    />
                                                    Countries by traffic
                                                </span>
                                            }
                                        />
                                        <RankingTable
                                            scrollable
                                            description='Network providers ordered by request count.'
                                            items={ispRequests}
                                            label='ISP / ASN'
                                            limit={500}
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <RadioTower
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-accent'
                                                    />
                                                    ISPs by requests
                                                </span>
                                            }
                                        />
                                        <RankingTable
                                            scrollable
                                            description='Network providers ordered by transferred traffic.'
                                            items={ispTraffic}
                                            label='ISP / ASN'
                                            limit={500}
                                            title={
                                                <span className='flex items-center gap-2'>
                                                    <RadioTower
                                                        aria-hidden='true'
                                                        className='h-4 w-4 text-accent'
                                                    />
                                                    ISPs by traffic
                                                </span>
                                            }
                                        />
                                    </div>
                                </div>
                            )}
                            {tab === 'logs' && <SiteAccessLogsView embeddedSiteId={siteId} />}
                            {tab === 'settings' && (
                                <div className='grid gap-6 lg:grid-cols-[200px_1fr]'>
                                    <nav className='flex flex-col gap-1 lg:sticky lg:top-0 lg:self-start'>
                                        {settingsNav.map((entry) => {
                                            if (entry.kind === 'divider') {
                                                return (
                                                    <div
                                                        className='my-1 border-t border-border'
                                                        key='divider'
                                                    />
                                                );
                                            }
                                            const item = settingsPages.find(
                                                (page) => page.id === entry.id
                                            );
                                            if (!item) return null;
                                            const Icon = item.icon;
                                            const itemClassName = (active: boolean) =>
                                                `flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors ${
                                                    active
                                                        ? 'bg-surface-secondary text-foreground'
                                                        : 'text-muted hover:bg-surface-secondary hover:text-foreground'
                                                }`;
                                            if (entry.kind === 'group') {
                                                return (
                                                    <div key={entry.id}>
                                                        <GuardedLink
                                                            className={itemClassName(false)}
                                                            to={`/sites/${siteId}/settings/${entry.id}`}
                                                        >
                                                            <Icon
                                                                aria-hidden='true'
                                                                className='h-4 w-4'
                                                            />
                                                            {item.label}
                                                        </GuardedLink>
                                                        <div className='ml-5 mt-1 space-y-1 border-l border-border pl-2'>
                                                            {entry.children.map((child) => (
                                                                <GuardedLink
                                                                    className={itemClassName(
                                                                        settingsPage === child.id
                                                                    )}
                                                                    key={child.id}
                                                                    to={`/sites/${siteId}/settings/${child.id}`}
                                                                >
                                                                    {child.label}
                                                                </GuardedLink>
                                                            ))}
                                                        </div>
                                                    </div>
                                                );
                                            }
                                            return (
                                                <GuardedLink
                                                    className={itemClassName(
                                                        settingsPage === item.id
                                                    )}
                                                    key={item.id}
                                                    to={`/sites/${siteId}/settings/${item.id}`}
                                                >
                                                    <Icon aria-hidden='true' className='h-4 w-4' />
                                                    {item.label}
                                                </GuardedLink>
                                            );
                                        })}
                                    </nav>
                                    <div className='min-w-0'>
                                        {settingsPage === 'basic' && (
                                            <div className='space-y-4'>
                                                <ContentCard noPadding>
                                                    <SectionHeader
                                                        title='Basic settings'
                                                        description='Rename or transfer this site.'
                                                    />
                                                    <div className='space-y-5 p-5'>
                                                        <FormField htmlFor='site-name' label='Name'>
                                                            <Input
                                                                id='site-name'
                                                                value={name}
                                                                variant='secondary'
                                                                onChange={(event) =>
                                                                    setName(event.target.value)
                                                                }
                                                            />
                                                        </FormField>
                                                        <FormField
                                                            htmlFor='site-cluster'
                                                            label='Cluster'
                                                            hint={
                                                                site.certificate_count > 0
                                                                    ? 'Remove certificates before transferring this site.'
                                                                    : 'Transferring removes this site from the current cluster nodes and republishes it to the new cluster.'
                                                            }
                                                        >
                                                            <SelectField
                                                                ariaLabel='Cluster'
                                                                className='w-full'
                                                                isDisabled={
                                                                    !canManage ||
                                                                    site.certificate_count > 0
                                                                }
                                                                id='site-cluster'
                                                                options={clusters.map(
                                                                    (cluster) => ({
                                                                        id: cluster.id,
                                                                        label: cluster.name,
                                                                    })
                                                                )}
                                                                value={targetCluster}
                                                                variant='secondary'
                                                                onChange={setTargetCluster}
                                                            />
                                                        </FormField>
                                                    </div>
                                                </ContentCard>
                                                <SiteClientIPSettings
                                                    waf={security.waf}
                                                    onChange={(waf) =>
                                                        setSecurity({ ...security, waf })
                                                    }
                                                />
                                                {canManage && (
                                                    <ContentCard noPadding>
                                                        <div className='border-b border-danger/20 px-5 py-4'>
                                                            <h2 className='text-sm font-semibold text-danger'>
                                                                Delete site
                                                            </h2>
                                                            <p className='mt-1 text-xs text-muted'>
                                                                Permanently removes configuration
                                                                and publish history.
                                                            </p>
                                                        </div>
                                                        <div className='flex justify-end p-5'>
                                                            <Button
                                                                variant='danger'
                                                                onPress={() =>
                                                                    setDeleteSiteOpen(true)
                                                                }
                                                            >
                                                                <Trash2
                                                                    aria-hidden='true'
                                                                    className='mr-1.5 h-4 w-4'
                                                                />
                                                                Delete site
                                                            </Button>
                                                        </div>
                                                    </ContentCard>
                                                )}
                                                <SettingsActionBar
                                                    error={
                                                        !clientIPValid
                                                            ? 'Add at least one trusted proxy network before saving.'
                                                            : undefined
                                                    }
                                                    isDirty={basicDirty || clientIPDirty}
                                                    isDiscardDisabled={saving}
                                                    onDiscard={() => {
                                                        setName(site.name);
                                                        setTargetCluster(site.cluster_id);
                                                        setSecurity((current) => ({
                                                            waf: {
                                                                ...current.waf,
                                                                trusted_proxy_chain:
                                                                    savedSecurityRef.current.waf
                                                                        .trusted_proxy_chain,
                                                                trusted_proxies:
                                                                    savedSecurityRef.current.waf
                                                                        .trusted_proxies,
                                                            },
                                                        }));
                                                    }}
                                                >
                                                    <Button
                                                        isDisabled={
                                                            saving || !name.trim() || !clientIPValid
                                                        }
                                                        onPress={() => void saveBasic()}
                                                    >
                                                        <Save
                                                            aria-hidden='true'
                                                            className='mr-1.5 h-4 w-4'
                                                        />
                                                        Save basic settings
                                                    </Button>
                                                </SettingsActionBar>
                                            </div>
                                        )}
                                        {settingsPage === 'domains' && (
                                            <div className='space-y-4'>
                                                <ContentCard noPadding>
                                                    <SectionHeader
                                                        title='Domain configuration'
                                                        description='One hostname per line. DNS should point to the CNAME target below.'
                                                    />
                                                    <div className='space-y-5 p-5'>
                                                        <FormField
                                                            htmlFor='site-domains'
                                                            label='Domains'
                                                        >
                                                            <TextArea
                                                                id='site-domains'
                                                                rows={7}
                                                                value={domainText}
                                                                variant='secondary'
                                                                onChange={(event) =>
                                                                    setDomainText(
                                                                        event.target.value
                                                                    )
                                                                }
                                                            />
                                                        </FormField>
                                                        {cnameTarget && (
                                                            <div className='space-y-2 rounded-lg bg-surface-secondary px-4 py-3'>
                                                                <div className='text-xs font-medium text-muted'>
                                                                    CNAME target
                                                                </div>
                                                                <code className='block overflow-x-auto text-sm'>
                                                                    {cnameTarget}
                                                                </code>
                                                                <p className='text-xs text-muted'>
                                                                    Create a CNAME for each
                                                                    hostname. For an apex domain,
                                                                    use your DNS provider&apos;s
                                                                    CNAME flattening, ALIAS, or
                                                                    ANAME record. Automatic DNS
                                                                    verification is not available
                                                                    yet.
                                                                </p>
                                                            </div>
                                                        )}
                                                    </div>
                                                </ContentCard>
                                                <SettingsActionBar
                                                    isDirty={domainsDirty}
                                                    isDiscardDisabled={saving}
                                                    onDiscard={() =>
                                                        setDomainText(site.domains.join('\n'))
                                                    }
                                                >
                                                    <Button
                                                        isDisabled={saving}
                                                        onPress={() =>
                                                            void runSave(
                                                                () =>
                                                                    updateSite({
                                                                        domains: domainText
                                                                            .split('\n')
                                                                            .map((value) =>
                                                                                value.trim()
                                                                            )
                                                                            .filter(Boolean),
                                                                    }),
                                                                'Domains saved.'
                                                            )
                                                        }
                                                    >
                                                        <Save
                                                            aria-hidden='true'
                                                            className='mr-1.5 h-4 w-4'
                                                        />
                                                        Save domains
                                                    </Button>
                                                </SettingsActionBar>
                                            </div>
                                        )}
                                        {settingsPage === 'http' && (
                                            <div className='space-y-4'>
                                                <ContentCard noPadding>
                                                    <SectionHeader
                                                        title='HTTP configuration'
                                                        description='Control the plain HTTP listener and HTTPS redirect.'
                                                    />
                                                    <div className='space-y-5 p-5'>
                                                        <div className='flex items-center justify-between gap-4'>
                                                            <div>
                                                                <div className='text-sm font-medium'>
                                                                    Enable HTTP
                                                                </div>
                                                                <div className='text-xs text-muted'>
                                                                    Accept requests over plain HTTP.
                                                                </div>
                                                            </div>
                                                            <ToggleSwitch
                                                                label='Enable HTTP'
                                                                isSelected={
                                                                    listener.http_enabled ?? true
                                                                }
                                                                onChange={(value) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        http_enabled: value,
                                                                    })
                                                                }
                                                            />
                                                        </div>
                                                        <FormField
                                                            htmlFor='http-port'
                                                            label='HTTP port'
                                                        >
                                                            <Input
                                                                id='http-port'
                                                                min={1}
                                                                max={65535}
                                                                type='number'
                                                                value={String(
                                                                    listener.http_port ?? 80
                                                                )}
                                                                variant='secondary'
                                                                onChange={(event) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        http_port: Number(
                                                                            event.target.value
                                                                        ),
                                                                    })
                                                                }
                                                            />
                                                        </FormField>
                                                        <div className='flex items-center justify-between gap-4'>
                                                            <div>
                                                                <div className='text-sm font-medium'>
                                                                    Redirect to HTTPS
                                                                </div>
                                                                <div className='text-xs text-muted'>
                                                                    Send HTTP requests to the secure
                                                                    listener.
                                                                </div>
                                                            </div>
                                                            <ToggleSwitch
                                                                label='Redirect to HTTPS'
                                                                isSelected={
                                                                    listener.redirect_http_to_https ??
                                                                    true
                                                                }
                                                                onChange={(value) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        redirect_http_to_https:
                                                                            value,
                                                                    })
                                                                }
                                                            />
                                                        </div>
                                                    </div>
                                                </ContentCard>
                                                <SettingsActionBar
                                                    isDirty={listenerDirty}
                                                    isDiscardDisabled={saving}
                                                    onDiscard={() =>
                                                        setListener(savedListenerRef.current)
                                                    }
                                                >
                                                    <Button
                                                        isDisabled={saving}
                                                        onPress={() => void saveListener()}
                                                    >
                                                        <Save
                                                            aria-hidden='true'
                                                            className='mr-1.5 h-4 w-4'
                                                        />
                                                        Save HTTP settings
                                                    </Button>
                                                </SettingsActionBar>
                                            </div>
                                        )}
                                        {settingsPage === 'https' && (
                                            <div className='space-y-4'>
                                                <ContentCard className='overflow-visible' noPadding>
                                                    <SectionHeader
                                                        title='HTTPS configuration'
                                                        description='Choose certificates and configure the HTTPS listener.'
                                                    />
                                                    <div className='space-y-5 p-5'>
                                                        <FormField
                                                            label='Certificates'
                                                            hint='Choose from the certificates configured in this cluster.'
                                                        >
                                                            <SearchableMultiAddField
                                                                addLabel='Add certificate'
                                                                dialogTitle='Select certificates'
                                                                emptyLabel='No certificates selected'
                                                                itemLabel='certificate'
                                                                options={certificateOptions}
                                                                searchPlaceholder='Search certificates…'
                                                                selected={certificateIds}
                                                                onChange={setCertificateIds}
                                                            />
                                                        </FormField>
                                                        <div className='flex items-center justify-between gap-4 rounded-xl border border-border/70 bg-surface-secondary/20 px-4 py-3.5'>
                                                            <div>
                                                                <div className='text-sm font-medium'>
                                                                    Enable HTTPS
                                                                </div>
                                                                <div className='mt-0.5 text-xs text-muted'>
                                                                    Serve this site over TLS using
                                                                    the selected certificates.
                                                                </div>
                                                            </div>
                                                            <ToggleSwitch
                                                                label='Enable HTTPS'
                                                                isSelected={Boolean(
                                                                    listener.https_enabled
                                                                )}
                                                                onChange={(https_enabled) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        https_enabled,
                                                                    })
                                                                }
                                                            />
                                                        </div>
                                                        <FormField
                                                            htmlFor='https-port'
                                                            label='HTTPS port'
                                                        >
                                                            <Input
                                                                id='https-port'
                                                                min={1}
                                                                max={65535}
                                                                type='number'
                                                                value={String(
                                                                    listener.https_port ?? 443
                                                                )}
                                                                variant='secondary'
                                                                onChange={(event) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        https_port: Number(
                                                                            event.target.value
                                                                        ),
                                                                    })
                                                                }
                                                            />
                                                        </FormField>
                                                    </div>
                                                </ContentCard>

                                                <ContentCard noPadding>
                                                    <SectionHeader
                                                        title='Advanced HTTPS settings'
                                                        description='Protocol compatibility, transport features, and strict transport security.'
                                                    />
                                                    <div className='space-y-5 p-5'>
                                                        <FormField
                                                            htmlFor='tls-min'
                                                            label='Minimum TLS version'
                                                        >
                                                            <SelectField
                                                                ariaLabel='Minimum TLS version'
                                                                id='tls-min'
                                                                options={[
                                                                    {
                                                                        id: 'TLS1_2',
                                                                        label: 'TLS 1.2',
                                                                    },
                                                                    {
                                                                        id: 'TLS1_3',
                                                                        label: 'TLS 1.3',
                                                                    },
                                                                ]}
                                                                value={
                                                                    listener.tls_min_version ??
                                                                    'TLS1_2'
                                                                }
                                                                variant='secondary'
                                                                onChange={(value) =>
                                                                    setListener({
                                                                        ...listener,
                                                                        tls_min_version: value,
                                                                    })
                                                                }
                                                            />
                                                        </FormField>
                                                        {[
                                                            ['HTTP/2', 'http2_enabled'],
                                                            ['HTTP/3', 'http3_enabled'],
                                                            [
                                                                'OCSP stapling',
                                                                'ocsp_stapling_enabled',
                                                            ],
                                                            ['HSTS', 'hsts_enabled'],
                                                            [
                                                                'HSTS include subdomains',
                                                                'hsts_include_subdomains',
                                                            ],
                                                            ['HSTS preload', 'hsts_preload'],
                                                        ].map(([label, key]) => (
                                                            <div
                                                                className='flex items-center justify-between gap-4'
                                                                key={key}
                                                            >
                                                                <div className='text-sm font-medium'>
                                                                    {label}
                                                                </div>
                                                                <ToggleSwitch
                                                                    label={label}
                                                                    isSelected={Boolean(
                                                                        listener[
                                                                            key as keyof SiteListenerConfig
                                                                        ]
                                                                    )}
                                                                    onChange={(value) =>
                                                                        setListener({
                                                                            ...listener,
                                                                            [key]: value,
                                                                        })
                                                                    }
                                                                />
                                                            </div>
                                                        ))}
                                                        {listener.hsts_enabled && (
                                                            <FormField
                                                                htmlFor='hsts-age'
                                                                label='HSTS max age'
                                                            >
                                                                <Input
                                                                    id='hsts-age'
                                                                    min={0}
                                                                    type='number'
                                                                    value={String(
                                                                        listener.hsts_max_age ??
                                                                            31536000
                                                                    )}
                                                                    variant='secondary'
                                                                    onChange={(event) =>
                                                                        setListener({
                                                                            ...listener,
                                                                            hsts_max_age: Number(
                                                                                event.target.value
                                                                            ),
                                                                        })
                                                                    }
                                                                />
                                                            </FormField>
                                                        )}
                                                    </div>
                                                </ContentCard>
                                                <SettingsActionBar
                                                    isDirty={listenerDirty || certificateIdsDirty}
                                                    isDiscardDisabled={saving}
                                                    onDiscard={() => {
                                                        setListener(savedListenerRef.current);
                                                        setCertificateIds(
                                                            new Set(site.certificate_ids)
                                                        );
                                                    }}
                                                >
                                                    <Button
                                                        isDisabled={saving}
                                                        onPress={() => void saveHTTPS()}
                                                    >
                                                        <ShieldCheck
                                                            aria-hidden='true'
                                                            className='mr-1.5 h-4 w-4'
                                                        />
                                                        Save HTTPS settings
                                                    </Button>
                                                </SettingsActionBar>
                                            </div>
                                        )}
                                        {settingsPage === 'origins' && (
                                            <div className='space-y-4'>
                                                <ContentCard title={<h2>Origin configuration</h2>}>
                                                    <OriginServersEditor
                                                        origins={origins}
                                                        onChange={setOrigins}
                                                    />
                                                </ContentCard>
                                                <SettingsActionBar
                                                    isDirty={originsDirty}
                                                    isDiscardDisabled={saving}
                                                    onDiscard={() =>
                                                        setOrigins(originDrafts(site.origins))
                                                    }
                                                >
                                                    <Button
                                                        isDisabled={
                                                            saving ||
                                                            origins.length === 0 ||
                                                            origins.some(
                                                                (origin) => !origin.address.trim()
                                                            )
                                                        }
                                                        onPress={() =>
                                                            void runSave(
                                                                () =>
                                                                    updateSite({
                                                                        origins: originPayload,
                                                                    }),
                                                                'Origins saved.'
                                                            )
                                                        }
                                                    >
                                                        <Cloud
                                                            aria-hidden='true'
                                                            className='mr-1.5 h-4 w-4'
                                                        />
                                                        Save origins
                                                    </Button>
                                                </SettingsActionBar>
                                            </div>
                                        )}
                                        {settingsPage === 'cache' && (
                                            <div className='space-y-4'>
                                                <SiteCachePurge
                                                    site={{
                                                        id: site.id,
                                                        name: site.name,
                                                        domains: site.domains,
                                                    }}
                                                />
                                                <SiteDevelopmentMode
                                                    disabled={saving || !canOperate}
                                                    enabled={cache.dev_mode ?? false}
                                                    onToggle={() => void toggleDevMode()}
                                                />
                                                <SiteCacheRules
                                                    cache={cache}
                                                    clusterDefaults={
                                                        clusterCachePolicy
                                                            ? {
                                                                  methods:
                                                                      clusterCachePolicy.methods,
                                                                  bypass_cache_control:
                                                                      clusterCachePolicy.bypass_cache_control,
                                                              }
                                                            : undefined
                                                    }
                                                    inheritedNotice={
                                                        clusterCachePolicy !== null ? (
                                                            <div className='flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-secondary/35 px-5 py-2.5 text-xs text-muted'>
                                                                <span>
                                                                    {clusterCachePolicy.rules
                                                                        .length > 0
                                                                        ? `${clusterCachePolicy.rules.length} cluster global cache ${clusterCachePolicy.rules.length === 1 ? 'rule' : 'rules'} also apply after site-specific rules.`
                                                                        : 'Cluster defaults (object size, response headers, default methods/bypass) apply automatically.'}
                                                                </span>
                                                                <GuardedLink
                                                                    className='font-medium text-accent hover:underline'
                                                                    to='/cache'
                                                                >
                                                                    Manage cluster cache
                                                                </GuardedLink>
                                                            </div>
                                                        ) : undefined
                                                    }
                                                    inheritedRules={clusterCachePolicy?.rules}
                                                    isDirty={cacheDirty}
                                                    saving={saving}
                                                    onChange={setCache}
                                                    onDiscard={() =>
                                                        setCache(savedCacheRef.current)
                                                    }
                                                    onSave={() => void saveCache()}
                                                />
                                            </div>
                                        )}
                                        {settingsPage === 'compression' && (
                                            <SiteCompressionSettings
                                                compression={compression}
                                                isDirty={compressionDirty}
                                                saving={saving}
                                                onChange={setCompression}
                                                onDiscard={() =>
                                                    setCompression(savedCompressionRef.current)
                                                }
                                                onSave={() => void saveCompression()}
                                            />
                                        )}
                                        {settingsPage === 'delivery' && (
                                            <SiteDeliverySettings
                                                isDirty={deliveryDirty}
                                                policy={delivery}
                                                saving={saving}
                                                onChange={setDelivery}
                                                onDiscard={() =>
                                                    setDelivery(savedDeliveryRef.current)
                                                }
                                                onSave={() => void saveDelivery()}
                                            />
                                        )}
                                        {settingsPage === 'security' && (
                                            <SiteSecuritySettings
                                                inheritedNotice={
                                                    clusterWAFSummary ? (
                                                        <div className='flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-secondary/35 px-5 py-2.5 text-xs text-muted'>
                                                            <span>
                                                                Cluster global WAF is{' '}
                                                                <strong className='font-medium text-foreground'>
                                                                    {clusterWAFSummary.enabled
                                                                        ? 'active'
                                                                        : 'paused'}
                                                                </strong>{' '}
                                                                ({clusterWAFSummary.ruleSets}{' '}
                                                                {clusterWAFSummary.ruleSets === 1
                                                                    ? 'rule set'
                                                                    : 'rule sets'}
                                                                , {clusterWAFSummary.activeRules}{' '}
                                                                active{' '}
                                                                {clusterWAFSummary.activeRules === 1
                                                                    ? 'rule'
                                                                    : 'rules'}
                                                                ) and runs after site-specific
                                                                rules.
                                                            </span>
                                                            <GuardedLink
                                                                className='font-medium text-accent hover:underline'
                                                                to='/waf'
                                                            >
                                                                Manage cluster WAF
                                                            </GuardedLink>
                                                        </div>
                                                    ) : undefined
                                                }
                                                isDirty={securityRulesDirty}
                                                policy={security}
                                                renderDSL={renderSecurityDSL}
                                                saving={saving}
                                                validateDSL={validateSecurityDSL}
                                                onChange={setSecurity}
                                                onDiscard={() =>
                                                    setSecurity((current) => ({
                                                        waf: {
                                                            ...current.waf,
                                                            enabled:
                                                                savedSecurityRef.current.waf
                                                                    .enabled,
                                                            body_inspect_limit_bytes:
                                                                savedSecurityRef.current.waf
                                                                    .body_inspect_limit_bytes,
                                                            body_over_limit_action:
                                                                savedSecurityRef.current.waf
                                                                    .body_over_limit_action,
                                                            rule_sets:
                                                                savedSecurityRef.current.waf
                                                                    .rule_sets,
                                                        },
                                                    }))
                                                }
                                                onSave={() => void saveSecurity()}
                                            />
                                        )}
                                    </div>
                                </div>
                            )}
                        </LoadingSurface>
                    </>
                )
            )}
            <ConfirmDialog
                danger
                clusterName={currentClusterName}
                confirmLabel='Delete site'
                confirmationText={site?.domains[0] || site?.name}
                description={`Delete site "${site?.name ?? ''}" and all of its configuration?`}
                impact='Traffic configuration is removed from all assigned nodes.'
                isOpen={deleteSiteOpen}
                recoverability='Not recoverable. If you recreate this site, you will need to publish it again.'
                title='Delete site?'
                onConfirm={() => {
                    setDeleteSiteOpen(false);
                    void deleteSite();
                }}
                onOpenChange={setDeleteSiteOpen}
            />
            <ConfirmDialog
                clusterName={currentClusterName}
                confirmLabel='Publish site'
                confirmationText={site?.domains[0] || site?.name}
                description={`Publish the current configuration for "${site?.name ?? ''}"?`}
                impact='All assigned nodes will receive a new configuration version.'
                isOpen={publishSiteOpen}
                loading={publishingSite}
                recoverability='A later publish can replace this version.'
                title='Publish site configuration?'
                onConfirm={() => {
                    setPublishSiteOpen(false);
                    void publish();
                }}
                onOpenChange={setPublishSiteOpen}
            />
        </div>
    );
}
