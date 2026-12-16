import type {
    AuthMethods,
    ExternalAuthStartResponse,
    LoginRequest,
    RecoveryCodesResponse,
    RegisterRequest,
    RegistrationConfig,
    TOTPMutationRequest,
    TOTPSetup,
    User,
} from './types.ts';

import { del, get, post } from './client.ts';

export const authApi = {
    methods: () => get<AuthMethods>('/auth/methods'),
    externalTOTP: (challenge: string, code: string) =>
        post<{ return_to: string }>('/auth/providers/totp', { challenge, code }),
    identities: () =>
        get<{ id: string; provider_id: string; issuer: string; email: string }[]>(
            '/auth/identities'
        ),
    unlinkIdentity: (id: string, data: TOTPMutationRequest) =>
        del<void>(`/auth/identities/${encodeURIComponent(id)}`, { data }),
    linkExternalProvider: (providerId: string, data: TOTPMutationRequest) =>
        post<ExternalAuthStartResponse>(
            `/auth/providers/${encodeURIComponent(providerId)}/link?return_to=${encodeURIComponent('/settings?external_link=success')}`,
            data
        ),
    login: (payload: LoginRequest) => post<User>('/auth/login', payload),
    register: (payload: RegisterRequest) => post<User>('/auth/register', payload),
    me: () => get<User>('/auth/me'),
    registrationConfig: () => get<RegistrationConfig>('/auth/registration-config'),
    setupTOTP: () => post<TOTPSetup>('/auth/totp/setup'),
    enableTOTP: (payload: TOTPMutationRequest) =>
        post<RecoveryCodesResponse>('/auth/totp/enable', payload),
    regenerateTOTPRecoveryCodes: (payload: TOTPMutationRequest) =>
        post<RecoveryCodesResponse>('/auth/totp/recovery-codes', payload),
    disableTOTP: (payload: TOTPMutationRequest) => del<void>('/auth/totp', { data: payload }),
    logout: () => post<void>('/auth/logout'),
};
