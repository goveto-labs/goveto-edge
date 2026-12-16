import type { AdminSettings, ReleaseUpdateStatus, UpdateAdminSettings } from './types.ts';

import { get, post, put } from './client.ts';

export interface LogServerStatus {
    configured: boolean;
    active: boolean;
    host: string;
}

export interface LogServerTestResult {
    host: string;
    server_version?: string;
    timescaledb_version?: string;
    latency_ms: number;
}

const logServerPath = '/admin/settings/log-server';

export const adminSettingsApi = {
    logServer: () => get<LogServerStatus>(logServerPath, { skipGlobalLoading: true }),
    testLogServer: (payload: { database_secret?: string } = {}) =>
        post<LogServerTestResult>(`${logServerPath}/test`, payload),
    updateLogServer: (payload: { database_secret: string } | { remove: true }) =>
        put<LogServerStatus>(logServerPath, payload),
    get: () => get<AdminSettings>('/admin/settings'),
    update: (payload: UpdateAdminSettings) => put<AdminSettings>('/admin/settings', payload),
    updateCheck: (refresh = false, signal?: AbortSignal) =>
        get<ReleaseUpdateStatus>(
            refresh ? '/admin/update-check?refresh=1' : '/admin/update-check',
            {
                signal,
                skipGlobalLoading: true,
            }
        ),
};
