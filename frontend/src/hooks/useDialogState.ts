import { useCallback, useState } from 'react';

export interface DialogVisibility {
    isOpen: boolean;
    backdropRef: (element: HTMLElement | null) => void;
}

// A dialog that needs a non-null model must stay mounted until HeroUI removes
// its backdrop. A new opening gets fresh form state even if exit was interrupted.
export function useDialogState<T>() {
    const [state, setState] = useState<{ value: T | null; isOpen: boolean; key: number }>({
        value: null,
        isOpen: false,
        key: 0,
    });
    const setValue = useCallback((value: T | null) => {
        setState((current) =>
            value === null
                ? { ...current, isOpen: false }
                : { value, isOpen: true, key: current.isOpen ? current.key : current.key + 1 }
        );
    }, []);
    const backdropRef = useCallback((element: HTMLElement | null) => {
        if (element) return;
        setState((current) => (current.isOpen ? current : { ...current, value: null }));
    }, []);
    return {
        value: state.value,
        key: state.key,
        setValue,
        visibility: { isOpen: state.isOpen, backdropRef },
    };
}
