import type { AxiosRequestConfig } from 'axios';
import type {
    JobExecution,
    JobMutationResponse,
    ManagedJob,
    ManagedJobKind,
    ManagedJobPage,
} from './types.ts';

import { buildQuery, get, post } from './client.ts';

function clusterPath(clusterId: string, path: string) {
    return `/clusters/${clusterId}${path}`;
}

export const jobsApi = (clusterId: string) => ({
    list: (
        filters: {
            kind?: string;
            status?: string;
            query?: string;
            page?: number;
            page_size?: number;
        } = {},
        config?: AxiosRequestConfig
    ) => get<ManagedJobPage>(clusterPath(clusterId, `/jobs${buildQuery(filters)}`), config),
    detail: (kind: ManagedJobKind, jobId: string, config?: AxiosRequestConfig) =>
        get<ManagedJob>(clusterPath(clusterId, `/jobs/${kind}/${jobId}`), config),
    executions: (kind: ManagedJobKind, jobId: string, config?: AxiosRequestConfig) =>
        get<JobExecution[]>(clusterPath(clusterId, `/jobs/${kind}/${jobId}/executions`), config),
    cancel: (kind: ManagedJobKind, jobId: string) =>
        post<JobMutationResponse>(clusterPath(clusterId, `/jobs/${kind}/${jobId}/cancel`)),
    replay: (kind: ManagedJobKind, jobId: string) =>
        post<JobMutationResponse>(clusterPath(clusterId, `/jobs/${kind}/${jobId}/replay`)),
});
