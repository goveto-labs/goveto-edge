import type { AdminSettings, ReleaseUpdateStatus, UpdateAdminSettings } from './types.ts';

import { get, put } from './client.ts';

export interface LogServerStatus {
    configured: boolean;
    active: boolean;
    host: string;
}

const logServerPath = '/admin/settings/log-server';

export const adminSettingsApi = {
    logServer: () => get<LogServerStatus>(logServerPath, { skipGlobalLoading: true }),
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
