import { createContext, createElement, useContext, useMemo, useSyncExternalStore } from 'react';

import { apiClient } from '@/api/client.ts';

declare module 'axios' {
    export interface AxiosRequestConfig {
        skipGlobalLoading?: boolean;
    }
}

interface ApiLoadingStore {
    pending: number;
    listeners: Set<() => void>;
}

const store: ApiLoadingStore = {
    pending: 0,
    listeners: new Set(),
};

function notify() {
    for (const listener of store.listeners) {
        listener();
    }
}

function subscribe(listener: () => void) {
    store.listeners.add(listener);
    return () => {
        store.listeners.delete(listener);
    };
}

function getSnapshot() {
    return store.pending;
}

let interceptorsInstalled = false;

function installInterceptors() {
    if (interceptorsInstalled) return;
    interceptorsInstalled = true;

    apiClient.interceptors.request.use((config) => {
        if (!config.skipGlobalLoading) {
            store.pending += 1;
            notify();
        }
        return config;
    });

    apiClient.interceptors.response.use(
        (response) => {
            if (!response.config?.skipGlobalLoading) {
                store.pending = Math.max(0, store.pending - 1);
                notify();
            }
            return response;
        },
        (error) => {
            const config = (
                error as { config?: { skipGlobalLoading?: boolean } } | null | undefined
            )?.config;
            if (!config?.skipGlobalLoading) {
                store.pending = Math.max(0, store.pending - 1);
                notify();
            }
            return Promise.reject(error);
        }
    );
}

installInterceptors();

interface ApiLoadingContextValue {
    pending: number;
    isLoading: boolean;
}

const ApiLoadingContext = createContext<ApiLoadingContextValue | null>(null);

export function ApiLoadingProvider({ children }: { children: React.ReactNode }) {
    const pending = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
    const value = useMemo(() => ({ pending, isLoading: pending > 0 }), [pending]);
    return createElement(ApiLoadingContext.Provider, { value }, children);
}

export function useApiLoading(): ApiLoadingContextValue {
    const context = useContext(ApiLoadingContext);
    if (!context) {
        throw new Error('useApiLoading must be used within an ApiLoadingProvider');
    }
    return context;
}
