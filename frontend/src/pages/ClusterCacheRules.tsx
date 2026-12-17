import { Alert, buttonVariants } from '@heroui/react';
import { SlidersHorizontal } from 'lucide-react';

import { FormError } from '@/components/FormField.tsx';
import { GuardedLink } from '@/components/GuardedLink.tsx';
import { LoadingSurface } from '@/components/LoadingSurface.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { SiteCacheRules } from '@/components/SiteCacheRules.tsx';
import { useClusterCachePolicy } from '@/hooks/useClusterCachePolicy.ts';

export default function ClusterCacheRules() {
    const { policy, setPolicy, canEdit, loading, saving, error, success, isDirty, discard, save } =
        useClusterCachePolicy('cluster-cache-rules');

    return (
        <div className='space-y-6'>
            <PageHeader
                actions={
                    <GuardedLink
                        className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                        to='/cache/settings'
                    >
                        <SlidersHorizontal className='h-4 w-4' />
                        Cache settings
                    </GuardedLink>
                }
                subtitle='Global ordered cache rules inherited by every site in the selected cluster. Site-specific rules match first, followed by these rules.'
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
                    cache={{ rules: policy.rules }}
                    clusterDefaults={{
                        methods: policy.methods,
                        bypass_cache_control: policy.bypass_cache_control,
                    }}
                    emptyDescription='Add global cache rules here to apply across every site in this cluster.'
                    emptyTitle='No cluster cache rules'
                    isDirty={isDirty && canEdit}
                    saveLabel='Save cluster cache rules'
                    saving={saving}
                    title='Cluster global cache rules'
                    onChange={(nextCache) =>
                        setPolicy((current) => ({ ...current, rules: nextCache.rules ?? [] }))
                    }
                    onDiscard={discard}
                    onSave={() => void save()}
                />
            </LoadingSurface>
        </div>
    );
}
