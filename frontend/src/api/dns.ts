import type { AxiosRequestConfig } from 'axios';
import type {
    DNSConfigResponse,
    DNSManagedRecord,
    DNSPlacement,
    DNSProviderDomain,
    DNSProviderType,
    DNSSyncJob,
    DNSZone,
} from './types.ts';

import { ApiError, del, get, post, put } from './client.ts';

function responseDetail(data: unknown): string {
    const body = data as {
        msg?: unknown;
        message?: unknown;
        Message?: unknown;
        detail?: unknown;
        error?: unknown;
    } | null;
    const nested = body?.error as { message?: unknown; msg?: unknown } | null;
    for (const value of [
        data,
        body?.msg,
        body?.message,
        body?.Message,
        body?.detail,
        body?.error,
        nested?.message,
        nested?.msg,
    ]) {
        if (typeof value !== 'string') continue;
        const text = value.trim();
        if (
            !text ||
            text.startsWith('<') ||
            /(?:accesskeyid|accesskeysecret|signature)(?:=|%3D)|stringtosign/i.test(text)
        )
            continue;
        return text.slice(0, 1024);
    }
    return '';
}

export function dnsErrorMessage(error: unknown, fallback: string): string {
    if (!(error instanceof ApiError) || error.status < 400) {
        return error instanceof Error ? error.message : fallback;
    }
    const detail = responseDetail(error.data);
    const id = error.requestId ? `, request ID: ${error.requestId}` : '';
    const reason =
        detail ||
        (error.status >= 500
            ? `${fallback}. No error details returned. Check the control API and reverse proxy logs.`
            : fallback);
    return `${reason} (HTTP ${error.status}${id})`;
}

export interface UpdateDNSConfig {
    primary_hostname: string;
    provider: DNSProviderType;
    zone: string;
    zone_id?: string;
    credentials?: Record<string, string>;
    default_ttl: number;
    proxied: boolean;
    placement: DNSPlacement;
    enabled: boolean;
}

export interface DNSDiscoveryRequest {
    provider: DNSProviderType;
    zone?: string;
    zone_id?: string;
    credentials?: Record<string, string>;
    config_id?: string;
}

export interface CreateDNSZoneRequest {
    provider: DNSProviderType;
    zone: string;
    zone_id?: string;
    credentials: Record<string, string>;
    enabled?: boolean;
}

export interface UpdateDNSZoneRequest {
    provider?: DNSProviderType;
    zone?: string;
    zone_id?: string;
    credentials?: Record<string, string>;
    enabled?: boolean;
}

export const dnsApi = (clusterId: string) => {
    const base = `/clusters/${clusterId}/dns`;
    return {
        config: (config?: AxiosRequestConfig) => get<DNSConfigResponse>(base, config),
        update: (payload: UpdateDNSConfig) => put<DNSConfigResponse>(base, payload),
        delete: () => del(base),
        refresh: () => post<DNSConfigResponse>(`${base}/refresh`),
        zones: () => get<DNSZone[]>(`${base}/zones`),
        createZone: (payload: CreateDNSZoneRequest) => post<DNSZone>(`${base}/zones`, payload),
        updateZone: (zoneConfigId: string, payload: UpdateDNSZoneRequest) =>
            put<DNSZone>(`${base}/zones/${zoneConfigId}`, payload),
        deleteZone: (zoneConfigId: string) => del(`${base}/zones/${zoneConfigId}`),
        records: (config?: AxiosRequestConfig) =>
            get<DNSManagedRecord[]>(`${base}/records`, config),
        jobs: (config?: AxiosRequestConfig) => get<DNSSyncJob[]>(`${base}/jobs`, config),
        sync: () => post<DNSSyncJob | null>(`${base}/sync`),
        rollback: () => post<DNSSyncJob>(`${base}/rollback`),
        discoverDomains: (payload: DNSDiscoveryRequest) =>
            post<DNSProviderDomain[]>(`${base}/discovery/domains`, payload),
    };
};
