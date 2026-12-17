import { Alert, buttonVariants } from '@heroui/react';
import { ListOrdered } from 'lucide-react';

import { ClusterCacheBehavior } from '@/components/ClusterCacheBehavior.tsx';
import { FormError } from '@/components/FormField.tsx';
import { GuardedLink } from '@/components/GuardedLink.tsx';
import { LoadingSurface } from '@/components/LoadingSurface.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { useClusterCachePolicy } from '@/hooks/useClusterCachePolicy.ts';

export default function ClusterCacheSettings() {
    const {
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
    } = useClusterCachePolicy('cluster-cache-settings');

    return (
        <div className='space-y-6'>
            <PageHeader
                actions={
                    <GuardedLink
                        className={buttonVariants({ size: 'sm', variant: 'secondary' })}
                        to='/cache'
                    >
                        <ListOrdered className='h-4 w-4' />
                        Cache rules
                    </GuardedLink>
                }
                subtitle='Cluster-wide cache limits, response headers, and default methods / Cache-Control bypass directives inherited across all sites.'
                title='Cache settings'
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
                            settings.
                        </Alert.Description>
                    </Alert.Content>
                </Alert>
            )}
            <LoadingSurface isLoading={loading}>
                <ClusterCacheBehavior
                    isDirty={isDirty && canEdit}
                    policy={policy}
                    saving={saving}
                    validationError={behaviorError}
                    onChange={setPolicy}
                    onDiscard={discard}
                    onSave={() => void save()}
                />
            </LoadingSurface>
        </div>
    );
}
