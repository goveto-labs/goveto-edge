import type { ReactNode } from 'react';

import { isLocalLoadingRoute } from '@/components/pageKey.ts';
import { useApiLoading } from '@/hooks/useApiLoading.tsx';

interface LoadingSurfaceProps {
    children: ReactNode;
    isLoading: boolean;
    className?: string;
    label?: string;
    showProgressBar?: boolean;
}

export function PageLoadingBar({ pathname }: { pathname: string }) {
    const { pending } = useApiLoading();
    const active = pending > 0 && !isLocalLoadingRoute(pathname);

    return (
        <div
            aria-hidden={!active}
            className={`pointer-events-none absolute inset-x-0 bottom-0 z-40 h-0.5 overflow-hidden bg-accent/15 transition-opacity duration-200 ease-out ${
                active ? 'opacity-100' : 'opacity-0'
            }`}
            role={active ? 'status' : undefined}
        >
            {active && <span className='sr-only'>Loading page data…</span>}
            <div className='local-loading-progress h-full bg-accent shadow-[0_0_10px_var(--color-accent)]' />
        </div>
    );
}

export function LoadingSurface({
    children,
    isLoading,
    className = '',
    label = 'Loading',
    showProgressBar = true,
}: LoadingSurfaceProps) {
    return (
        <div aria-busy={isLoading || undefined} className={`relative ${className}`}>
            <div
                aria-hidden={!isLoading}
                className={`absolute inset-0 z-40 overflow-hidden rounded-xl bg-background/55 backdrop-blur-[1px] transition-opacity duration-200 ease-out ${
                    isLoading ? 'opacity-100' : 'pointer-events-none opacity-0'
                }`}
                role='status'
            >
                <span className='sr-only'>{label}…</span>
                {showProgressBar && (
                    <div className='absolute inset-x-0 top-0 h-1 overflow-hidden bg-accent/15'>
                        <div className='local-loading-progress h-full bg-accent shadow-[0_0_10px_var(--color-accent)]' />
                    </div>
                )}
            </div>
            {children}
        </div>
    );
}
