import type { ReactNode } from 'react';

import { Button, Modal } from '@heroui/react';
import { X } from 'lucide-react';

import { useCluster } from '@/hooks/useCluster.ts';

interface DialogShellProps {
    children: ReactNode;
    isOpen: boolean;
    onOpenChange: (open: boolean) => void;
    title: ReactNode;
    subtitle?: ReactNode;
    icon?: ReactNode;
    size?: 'sm' | 'md' | 'lg' | 'xl';
    isDismissable?: boolean;
    clusterContext?: 'current' | 'target' | 'none';
}

export function DialogShell({
    children,
    isOpen,
    onOpenChange,
    title,
    subtitle,
    icon,
    size = 'md',
    isDismissable = true,
    clusterContext = 'current',
}: DialogShellProps) {
    const { clusterId, clusters } = useCluster();
    const clusterName = clusters.find((cluster) => cluster.id === clusterId)?.name;
    const showCluster = clusterName && clusterContext !== 'none';
    const handleOpenChange = (open: boolean) => {
        if (!open && !isDismissable) return;
        onOpenChange(open);
    };
    return (
        <Modal isOpen={isOpen} onOpenChange={handleOpenChange}>
            <Modal.Backdrop isDismissable={isDismissable}>
                <Modal.Container
                    placement='center'
                    size={size as 'sm' | 'md' | 'lg' | 'cover' | 'full' | 'xs' | undefined}
                >
                    <Modal.Dialog
                        className={`overflow-hidden rounded-2xl border border-border bg-surface p-0 shadow-xl overscroll-contain ${size === 'xl' ? 'mx-4 max-w-5xl sm:mx-6' : ''}`}
                    >
                        <div className='flex items-start justify-between border-b border-border bg-surface-secondary/50 px-6 py-4'>
                            <div className='flex min-w-0 flex-1 items-center gap-3'>
                                {icon && (
                                    <div className='flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface text-muted'>
                                        {icon}
                                    </div>
                                )}
                                <div className='min-w-0'>
                                    <Modal.Heading className='text-lg font-semibold'>
                                        {title}
                                    </Modal.Heading>
                                    {subtitle && <p className='text-sm text-muted'>{subtitle}</p>}
                                    {showCluster && (
                                        <p className='mt-1 text-xs font-medium text-muted'>
                                            {clusterContext === 'target'
                                                ? 'Target cluster'
                                                : 'Cluster'}
                                            : {clusterName}
                                        </p>
                                    )}
                                </div>
                            </div>
                            <Button
                                isIconOnly
                                aria-label='Close dialog'
                                className='-mr-2 -mt-2 text-muted'
                                isDisabled={!isDismissable}
                                size='sm'
                                variant='ghost'
                                onPress={() => handleOpenChange(false)}
                            >
                                <X aria-hidden='true' className='h-4 w-4' />
                            </Button>
                        </div>
                        {children}
                    </Modal.Dialog>
                </Modal.Container>
            </Modal.Backdrop>
        </Modal>
    );
}

interface DialogFooterProps {
    children: ReactNode;
}

export function DialogFooter({ children }: DialogFooterProps) {
    return (
        <div className='flex justify-end gap-2 border-t border-border bg-surface-secondary/30 px-6 py-4'>
            {children}
        </div>
    );
}
