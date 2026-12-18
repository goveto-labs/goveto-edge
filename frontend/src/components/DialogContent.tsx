import type { ReactNode } from 'react';

import { memo } from 'react';

// Keep the last open render while HeroUI animates the overlay out. Placing this
// inside the portal lets HeroUI release the snapshot when it removes the DOM.
export const DialogContent = memo(
    function DialogContent({ children }: { children: ReactNode; isOpen: boolean }) {
        return <>{children}</>;
    },
    (_, next) => !next.isOpen
);
