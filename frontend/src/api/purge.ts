import type { AxiosRequestConfig } from 'axios';
import type { PrewarmResult, PurgeJob, PurgeType } from './types.ts';

import { get, post } from './client.ts';

function clusterPath(clusterId: string, path: string) {
    return `/clusters/${clusterId}${path}`;
}

export const purgeApi = (clusterId: string) => ({
    enqueue: (siteId: string, payload: { type: PurgeType; value?: string }) =>
        post<PurgeJob>(clusterPath(clusterId, `/sites/${siteId}/purge`), payload),
    list: (siteId: string, config?: AxiosRequestConfig) =>
        get<PurgeJob[]>(clusterPath(clusterId, `/sites/${siteId}/purge`), config),
    get: (siteId: string, jobId: string) =>
        get<PurgeJob>(clusterPath(clusterId, `/sites/${siteId}/purge/${jobId}`)),
    prewarm: (siteId: string, urls: string[]) =>
        post<PrewarmResult[]>(clusterPath(clusterId, `/sites/${siteId}/prewarm`), { urls }),
});
