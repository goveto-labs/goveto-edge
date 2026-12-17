import type { ClusterCachePolicy } from '@/api';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { ApiError, clusterApi } from '@/api';
import {
    bypassDirectivesValid,
    DEFAULT_BYPASS_DIRECTIVES,
    DEFAULT_CACHE_BODY_BYTES,
    DEFAULT_CACHE_METHODS,
    MAX_CACHE_BODY_BYTES,
} from '@/components/cacheShared.tsx';
import { useCluster } from '@/hooks/useCluster.ts';
import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';
import { valuesEqual } from '@/pages/site-detail/ui.tsx';
import { canOperateCluster } from '@/utils/rbac.ts';

export function defaultClusterCache(): ClusterCachePolicy {
    return {
        response_headers: { x_cache: true, age: true },
        max_body_bytes: DEFAULT_CACHE_BODY_BYTES,
        methods: [...DEFAULT_CACHE_METHODS],
        bypass_cache_control: [...DEFAULT_BYPASS_DIRECTIVES],
        surrogate_key_header: 'Surrogate-Key',
        rules: [],
    };
}

function errorMessage(error: unknown, fallback: string) {
    return error instanceof ApiError || error instanceof Error ? error.message : fallback;
}

export function useClusterCachePolicy(unsavedKey: string) {
    const { clusterId, clusters, ready } = useCluster();
    const role = clusters.find((cluster) => cluster.id === clusterId)?.role;
    const canEdit = !ready || canOperateCluster(role);
    const api = useMemo(() => clusterApi(clusterId), [clusterId]);
    const [policy, setPolicy] = useState<ClusterCachePolicy>(defaultClusterCache);
    const savedRef = useRef<ClusterCachePolicy>(defaultClusterCache());
    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState('');
    const [success, setSuccess] = useState('');

    const isDirty = !valuesEqual(policy, savedRef.current);
    const discard = useCallback(() => {
        setPolicy(savedRef.current);
    }, []);
    useUnsavedChanges(isDirty, unsavedKey, discard);

    const maxBodyBytes = policy.max_body_bytes ?? DEFAULT_CACHE_BODY_BYTES;
    const methods = policy.methods ?? DEFAULT_CACHE_METHODS;
    const bypass = policy.bypass_cache_control ?? DEFAULT_BYPASS_DIRECTIVES;
    const behaviorError =
        maxBodyBytes < 1 || maxBodyBytes > MAX_CACHE_BODY_BYTES
            ? 'Set a valid maximum object size (1 B – 4 GB).'
            : methods.length === 0
              ? 'Select at least one default cacheable method.'
              : !bypassDirectivesValid(bypass)
                ? 'Fix invalid bypass Cache-Control directives.'
                : undefined;

    const load = useCallback(async () => {
        if (!clusterId) return;
        setLoading(true);
        setError('');
        try {
            const loaded = await api.cacheRules();
            const normalized: ClusterCachePolicy = {
                ...defaultClusterCache(),
                ...loaded,
                rules: loaded.rules ?? [],
            };
            savedRef.current = normalized;
            setPolicy(normalized);
        } catch (loadError) {
            setError(errorMessage(loadError, 'Failed to load cluster cache policy'));
        } finally {
            setLoading(false);
        }
    }, [api, clusterId]);

    useEffect(() => {
        void load();
    }, [load]);

    const save = async (nextPolicy: ClusterCachePolicy = policy) => {
        if (!clusterId || behaviorError) return;
        setSaving(true);
        setError('');
        setSuccess('');
        try {
            const result = await api.updateCacheRules(nextPolicy);
            const updated: ClusterCachePolicy = {
                ...defaultClusterCache(),
                ...result,
                rules: result.rules ?? [],
            };
            savedRef.current = updated;
            setPolicy(updated);
            if (result.publish_error) {
                setError(
                    `Cluster cache policy saved, but republish reported an error: ${result.publish_error}`
                );
            } else {
                setSuccess('Cluster cache policy saved and queued for all sites in this cluster.');
            }
        } catch (saveError) {
            setError(errorMessage(saveError, 'Failed to save cluster cache policy'));
        } finally {
            setSaving(false);
        }
    };

    return {
        policy,
        setPolicy,
        canEdit,
        loading,
        saving,
        error,
        success,
        isDirty,
        behaviorError,
        discard,
        save,
    };
}
