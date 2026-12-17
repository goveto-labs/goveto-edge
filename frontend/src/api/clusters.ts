import type { AxiosRequestConfig } from 'axios';
import type {
    ClusterCachePolicy,
    ClusterCacheUpdateResponse,
    ClusterChoice,
    ClusterGroup,
    ClusterListResponse,
    ClusterMember,
    ClusterRegion,
    ClusterRole,
    ClusterSecurityUpdateResponse,
    DNSLine,
    LogpushDestination,
    LogpushDestinationInput,
    NotificationChannel,
    NotificationChannelInput,
    SecurityPolicy,
    WAFDSLRenderResponse,
    WAFDSLRequest,
    WAFDSLValidationResponse,
} from './types.ts';

import { del, get, post, put } from './client.ts';

export const clustersApi = {
    list: () => get<ClusterListResponse>('/clusters'),
    create: (name: string) =>
        post<{ cluster: ClusterChoice; selected_cluster_id: string }>('/clusters', { name }),
    select: (clusterId: string) =>
        put<{ selected_cluster_id: string }>('/session/cluster', { cluster_id: clusterId }),
};

function clusterPath(clusterId: string, path: string) {
    return `/clusters/${clusterId}${path}`;
}

export const clusterApi = (clusterId: string) => ({
    dnsLines: (config?: AxiosRequestConfig) =>
        get<DNSLine[]>(clusterPath(clusterId, '/dns-lines'), config),

    groups: () => get<ClusterGroup[]>(clusterPath(clusterId, '/groups')),
    createGroup: (name: string) => post<ClusterGroup>(clusterPath(clusterId, '/groups'), { name }),

    regions: (config?: AxiosRequestConfig) =>
        get<ClusterRegion[]>(clusterPath(clusterId, '/regions'), config),
    createRegion: (name: string) =>
        post<ClusterRegion>(clusterPath(clusterId, '/regions'), { name }),

    members: () => get<ClusterMember[]>(clusterPath(clusterId, '/members')),
    addMember: (payload: { user_id: string; permission: string }) =>
        post<ClusterMember>(clusterPath(clusterId, '/members'), payload),
    addMemberByEmail: (payload: { email: string; permission: 'VIEWER' | 'OPERATOR' }) =>
        post<ClusterMember>(clusterPath(clusterId, '/members'), payload),
    updateMember: (userId: string, permission: ClusterRole) =>
        put<ClusterMember>(clusterPath(clusterId, `/members/${userId}`), { permission }),
    removeMember: (userId: string) => del<void>(clusterPath(clusterId, `/members/${userId}`)),

    notificationChannels: () =>
        get<NotificationChannel[]>(clusterPath(clusterId, '/notification-channels')),
    createNotificationChannel: (payload: NotificationChannelInput) =>
        post<NotificationChannel>(clusterPath(clusterId, '/notification-channels'), payload),
    updateNotificationChannel: (channelId: string, payload: NotificationChannelInput) =>
        put<NotificationChannel>(
            clusterPath(clusterId, `/notification-channels/${channelId}`),
            payload
        ),
    deleteNotificationChannel: (channelId: string) =>
        del(clusterPath(clusterId, `/notification-channels/${channelId}`)),
    testNotificationChannel: (channelId: string) =>
        post<{ delivered: boolean }>(
            clusterPath(clusterId, `/notification-channels/${channelId}/test`)
        ),
    testDraftNotificationChannel: (payload: { url: string; name?: string }) =>
        post<{ delivered: boolean }>(
            clusterPath(clusterId, '/notification-channels/test'),
            payload
        ),

    logpushDestinations: () =>
        get<LogpushDestination[]>(clusterPath(clusterId, '/logpush-destinations')),
    createLogpushDestination: (payload: LogpushDestinationInput) =>
        post<LogpushDestination>(clusterPath(clusterId, '/logpush-destinations'), payload),
    updateLogpushDestination: (destinationId: string, payload: LogpushDestinationInput) =>
        put<LogpushDestination>(
            clusterPath(clusterId, `/logpush-destinations/${destinationId}`),
            payload
        ),
    deleteLogpushDestination: (destinationId: string) =>
        del(clusterPath(clusterId, `/logpush-destinations/${destinationId}`)),
    testLogpushDestination: (destinationId: string) =>
        post<{ delivered: boolean }>(
            clusterPath(clusterId, `/logpush-destinations/${destinationId}/test`)
        ),
    testDraftLogpushDestination: (payload: LogpushDestinationInput) =>
        post<{ delivered: boolean }>(clusterPath(clusterId, '/logpush-destinations/test'), payload),

    security: () => get<SecurityPolicy>(clusterPath(clusterId, '/policy/security')),
    updateSecurity: (payload: SecurityPolicy) =>
        put<ClusterSecurityUpdateResponse>(clusterPath(clusterId, '/policy/security'), payload),
    renderSecurityDSL: (payload: WAFDSLRequest) =>
        post<WAFDSLRenderResponse>(clusterPath(clusterId, '/policy/security/dsl/render'), payload),
    validateSecurityDSL: (payload: WAFDSLRequest) =>
        post<WAFDSLValidationResponse>(
            clusterPath(clusterId, '/policy/security/dsl/validate'),
            payload
        ),
    cacheRules: () => get<ClusterCachePolicy>(clusterPath(clusterId, '/policy/cache')),
    updateCacheRules: (payload: ClusterCachePolicy) =>
        put<ClusterCacheUpdateResponse>(clusterPath(clusterId, '/policy/cache'), payload),
});
