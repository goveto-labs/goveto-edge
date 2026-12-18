import type { SiteSummary } from '@/api';
import type { DialogVisibility } from '@/hooks/useDialogState.ts';

import { Button, Input, Spinner, TextArea } from '@heroui/react';
import { Copy, Info } from 'lucide-react';
import { useRef, useState } from 'react';

import { ApiError } from '@/api';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';
import { normalizeDomain, validateDomain } from '@/utils/domain.ts';

interface CopySiteDialogProps {
    site: Pick<SiteSummary, 'name' | 'domains'>;
    visibility: DialogVisibility;
    onClose: () => void;
    onCopy: (payload: { name: string; domains: string[] }) => Promise<void>;
}

export function CopySiteDialog({ visibility, site, onClose, onCopy }: CopySiteDialogProps) {
    const nameRef = useRef<HTMLInputElement>(null);
    const domainsRef = useRef<HTMLTextAreaElement>(null);
    const [submitted, setSubmitted] = useState(false);
    const [name, setName] = useState(`${site.name} copy`);
    const [input, setInput] = useState('');
    const [pending, setPending] = useState(false);
    const [error, setError] = useState('');
    const domains = [...new Set(input.split(/\r?\n/).map(normalizeDomain).filter(Boolean))];
    const sourceDomains = new Set((site.domains ?? []).map(normalizeDomain));
    const nameError = name.trim() ? '' : 'Enter a site name.';
    const domainError = /[,，]/.test(input)
        ? 'Enter one domain per line instead of using commas.'
        : domains.length === 0
          ? 'Enter at least one new domain.'
          : domains
                .map(
                    (domain) =>
                        validateDomain(domain, false) ||
                        (sourceDomains.has(domain)
                            ? `${domain} already belongs to the original site. Use a different domain.`
                            : '')
                )
                .find(Boolean);

    async function submit() {
        if (pending) return;
        setSubmitted(true);
        if (nameError || domainError) {
            (nameError ? nameRef : domainsRef).current?.focus();
            return;
        }
        setPending(true);
        setError('');
        try {
            await onCopy({ name: name.trim(), domains });
        } catch (err) {
            setError(err instanceof ApiError ? err.message : 'Could not copy the site. Try again.');
            setPending(false);
        }
    }

    return (
        <DialogShell
            {...visibility}
            isDismissable={!pending}
            title='Copy site'
            icon={<Copy aria-hidden='true' className='h-5 w-5' />}
            subtitle={<span className='break-words'>Copy settings from “{site.name}”</span>}
            onOpenChange={(open) => {
                if (!open) onClose();
            }}
        >
            <form
                className='flex min-h-0 flex-col'
                noValidate
                onSubmit={(event) => {
                    event.preventDefault();
                    void submit();
                }}
                onChange={() => setError('')}
            >
                <div className='space-y-4 overflow-y-auto overscroll-contain break-words px-6 py-5'>
                    <FormField
                        required
                        label='New site name'
                        htmlFor='copy-site-name'
                        error={submitted ? nameError : undefined}
                    >
                        <Input
                            autoFocus
                            required
                            ref={nameRef}
                            id='copy-site-name'
                            name='name'
                            autoComplete='off'
                            aria-invalid={submitted && !!nameError}
                            readOnly={pending}
                            variant='secondary'
                            value={name}
                            onChange={(event) => setName(event.target.value)}
                        />
                    </FormField>
                    <FormField
                        required
                        label='New domains'
                        htmlFor='copy-site-domains'
                        error={submitted ? domainError : undefined}
                        hint='Enter one domain per line. Blank lines and duplicates are ignored.'
                    >
                        <TextArea
                            required
                            ref={domainsRef}
                            id='copy-site-domains'
                            name='domains'
                            autoComplete='off'
                            spellCheck={false}
                            autoCapitalize='none'
                            aria-invalid={submitted && !!domainError}
                            readOnly={pending}
                            rows={3}
                            placeholder={'example.com\nwww.example.com\nassets.example.com'}
                            variant='secondary'
                            value={input}
                            onChange={(event) => setInput(event.target.value)}
                        />
                    </FormField>
                    <div className='flex gap-2 rounded-lg bg-surface-secondary p-3 text-sm'>
                        <Info aria-hidden='true' className='mt-0.5 h-4 w-4 shrink-0' />
                        <p>The copy will be queued for publishing with HTTP only.</p>
                    </div>
                    {error && <FormError message={error} />}
                </div>
                <DialogFooter>
                    <Button isDisabled={pending} type='button' variant='ghost' onPress={onClose}>
                        Cancel
                    </Button>
                    <Button isDisabled={pending} type='submit'>
                        {pending && <Spinner size='sm' />}
                        {pending ? 'Copying…' : 'Copy site'}
                    </Button>
                </DialogFooter>
            </form>
        </DialogShell>
    );
}
