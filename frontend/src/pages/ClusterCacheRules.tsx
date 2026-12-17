import type { CachePolicy } from '@/api';

import { Alert } from '@heroui/react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ApiError, clusterApi } from '@/api';
import { FormError } from '@/components/FormField.tsx';
import { LoadingSurface } from '@/components/LoadingSurface.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { SiteCacheRules } from '@/components/SiteCacheRules.tsx';
import { useCluster } from '@/hooks/useCluster.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import { valuesEqual } from '@/pages/site-detail/ui.tsx';
import { canOperateCluster } from '@/utils/rbac.ts';

function errorMessage(error: unknown, fallback: string) {
    return error instanceof ApiError || error instanceof Error ? error.message : fallback;
}

export default function ClusterCacheRules() {
    const { clusterId, clusters, ready } = useCluster();
    const role = clusters.find((cluster) => cluster.id === clusterId)?.role;
    const canEdit = !ready || canOperateCluster(role);
    const api = useMemo(() => clusterApi(clusterId), [clusterId]);
    const [cache, setCache] = useState<CachePolicy>({ rules: [] });
    const savedRef = useRef<CachePolicy>({ rules: [] });
    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState('');
    const [success, setSuccess] = useState('');

    const isDirty = !valuesEqual(cache.rules ?? [], savedRef.current.rules ?? []);
    const discard = useCallback(() => {
        setCache(savedRef.current);
    }, []);
    useUnsavedChanges(isDirty, 'cluster-cache-rules', discard);

    const load = useCallback(async () => {
        if (!clusterId) return;
        setLoading(true);
        setError('');
        try {
            const loaded = await api.cacheRules();
            const policy: CachePolicy = { rules: loaded.rules ?? [] };
            savedRef.current = policy;
            setCache(policy);
        } catch (loadError) {
            setError(errorMessage(loadError, 'Failed to load cluster cache rules'));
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
            const result = await api.updateCacheRules({ rules: cache.rules ?? [] });
            const updated: CachePolicy = { rules: result.rules ?? [] };
            savedRef.current = updated;
            setCache(updated);
            if (result.publish_error) {
                setError(
                    `Cluster cache rules saved, but republish reported an error: ${result.publish_error}`
                );
            } else {
                setSuccess('Cluster cache rules saved and queued for all sites in this cluster.');
            }
        } catch (saveError) {
            setError(errorMessage(saveError, 'Failed to save cluster cache rules'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className='space-y-6'>
            <PageHeader
                subtitle='Global ordered cache rules inherited by every site in the selected cluster. Site-specific rules match first, followed by these cluster rules.'
                title='Cache'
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
                            Operator or owner permission is required to modify cluster-wide cache
                            rules.
                        </Alert.Description>
                    </Alert.Content>
                </Alert>
            )}
            <LoadingSurface isLoading={loading}>
                <SiteCacheRules
                    cache={cache}
                    emptyDescription='Add global cache rules here to apply across every site in this cluster.'
                    emptyTitle='No cluster cache rules'
                    isDirty={isDirty && canEdit}
                    saveLabel='Save cluster cache rules'
                    saving={saving}
                    title='Cluster global cache rules'
                    onChange={setCache}
                    onDiscard={discard}
                    onSave={() => void save()}
                />
            </LoadingSurface>
        </div>
    );
}
