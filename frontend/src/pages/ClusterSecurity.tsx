import type { SecurityPolicy, WAFDSLRequest } from '@/api';

import { Alert } from '@heroui/react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ApiError, clusterApi } from '@/api';
import { FormError } from '@/components/FormField.tsx';
import { LoadingSurface } from '@/components/LoadingSurface.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { SiteSecuritySettings } from '@/components/SiteSecuritySettings.tsx';
import { useCluster } from '@/hooks/useCluster.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import { valuesEqual, withSecurityEditorIDs } from '@/pages/site-detail/ui.tsx';
import { canOperateCluster } from '@/utils/rbac.ts';

function defaultClusterSecurity(): SecurityPolicy {
    return {
        waf: {
            enabled: true,
            trusted_proxy_chain: false,
            trusted_proxies: [],
            rule_sets: [],
        },
    };
}

function errorMessage(error: unknown, fallback: string) {
    return error instanceof ApiError || error instanceof Error ? error.message : fallback;
}

export default function ClusterSecurity() {
    const { clusterId, clusters, ready } = useCluster();
    const role = clusters.find((cluster) => cluster.id === clusterId)?.role;
    const canEdit = !ready || canOperateCluster(role);
    const api = useMemo(() => clusterApi(clusterId), [clusterId]);
    const [policy, setPolicy] = useState<SecurityPolicy>(defaultClusterSecurity);
    const savedRef = useRef<SecurityPolicy>(defaultClusterSecurity());
    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState('');
    const [success, setSuccess] = useState('');

    const isDirty = !valuesEqual(policy, savedRef.current);
    const discard = useCallback(() => {
        setPolicy(savedRef.current);
    }, []);
    useUnsavedChanges(isDirty, 'cluster-waf', discard);

    const load = useCallback(async () => {
        if (!clusterId) return;
        setLoading(true);
        setError('');
        try {
            const loaded = withSecurityEditorIDs(await api.security());
            savedRef.current = loaded;
            setPolicy(loaded);
        } catch (loadError) {
            setError(errorMessage(loadError, 'Failed to load cluster WAF policy'));
        } finally {
            setLoading(false);
        }
    }, [api, clusterId]);

    useEffect(() => {
        void load();
    }, [load]);

    const save = async () => {
        if (!clusterId) return;
        setSaving(true);
        setError('');
        setSuccess('');
        try {
            const result = await api.updateSecurity(policy);
            const updated = withSecurityEditorIDs({ waf: result.waf });
            savedRef.current = updated;
            setPolicy(updated);
            if (result.publish_error) {
                setError(
                    `Cluster WAF rules saved, but republish reported an error: ${result.publish_error}`
                );
            } else {
                setSuccess('Cluster WAF rules saved and queued for all sites in this cluster.');
            }
        } catch (saveError) {
            setError(errorMessage(saveError, 'Failed to save cluster WAF policy'));
        } finally {
            setSaving(false);
        }
    };

    const renderDSL = useCallback(
        (request: WAFDSLRequest) => api.renderSecurityDSL(request),
        [api]
    );
    const validateDSL = useCallback(
        (request: WAFDSLRequest) => api.validateSecurityDSL(request),
        [api]
    );

    return (
        <div className='space-y-6'>
            <PageHeader
                subtitle='Built-in protections and global WAF rule sets inherited by every site in the selected cluster. Site-level rules run first, followed by these global rules.'
                title='WAF'
            />
            {error && <FormError message={error} />}
            {success && (
                <Alert status='success'>
                    <Alert.Content>
                        <Alert.Title>{success}</Alert.Title>
                    </Alert.Content>
                </Alert>
            )}
            {!canEdit && (
                <Alert status='warning'>
                    <Alert.Content>
                        <Alert.Title>Read-only access</Alert.Title>
                        <Alert.Description>
                            Operator or owner permission is required to modify cluster-wide WAF
                            rules.
                        </Alert.Description>
                    </Alert.Content>
                </Alert>
            )}
            <LoadingSurface isLoading={loading}>
                <SiteSecuritySettings
                    dslSubtitle='Cluster global WAF policy'
                    emptyTitle='No cluster WAF rule sets configured.'
                    isDirty={isDirty && canEdit}
                    policy={policy}
                    renderDSL={renderDSL}
                    saveLabel='Save cluster WAF'
                    saving={saving}
                    title='Cluster global WAF'
                    validateDSL={validateDSL}
                    onChange={setPolicy}
                    onDiscard={discard}
                    onSave={() => void save()}
                />
            </LoadingSurface>
        </div>
    );
}
