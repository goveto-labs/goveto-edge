import type { LinkProps } from 'react-router-dom';

import { Link, useLocation, useNavigate } from 'react-router-dom';

import { useUnsavedChanges } from '@/hooks/useUnsavedChanges.tsx';

export function GuardedLink({
    to,
    ...props
}: Pick<LinkProps, 'children' | 'className' | 'aria-current'> & { to: string }) {
    const { hasUnsavedChanges, requestAction } = useUnsavedChanges();
    const navigate = useNavigate();
    const { pathname } = useLocation();

    return (
        <Link
            {...props}
            to={to}
            onClick={(event) => {
                if (
                    event.button !== 0 ||
                    event.metaKey ||
                    event.ctrlKey ||
                    event.shiftKey ||
                    event.altKey
                )
                    return;
                if (pathname === to) {
                    event.preventDefault();
                } else if (hasUnsavedChanges) {
                    event.preventDefault();
                    requestAction(() => navigate(to));
                }
            }}
        />
    );
}
