import type { ButtonVariants } from '@heroui/react';
import type { LinkProps } from 'react-router-dom';

import { buttonVariants } from '@heroui/react';
import { Link } from 'react-router-dom';

export function ButtonLink({
    size,
    variant,
    isIconOnly,
    fullWidth,
    className,
    ...props
}: LinkProps & ButtonVariants) {
    return (
        <Link
            {...props}
            className={buttonVariants({ size, variant, isIconOnly, fullWidth, className })}
            data-slot='button'
        />
    );
}
