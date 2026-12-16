import type { AdminSettings, ReleaseUpdateStatus, UpdateAdminSettings } from './types.ts';

import { get, put } from './client.ts';

export const adminSettingsApi = {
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
