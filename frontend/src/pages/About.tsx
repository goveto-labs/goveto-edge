import { ExternalLink } from 'lucide-react';

import { ContentCard } from '@/components/ContentCard.tsx';
import { useConsoleVersion } from '@/hooks/useConsoleVersion.ts';

const docsURL = '#';
const repositoryURL = 'https://github.com/goveto-labs/goveto-edge';
const releasesURL = 'https://github.com/goveto-labs/goveto-edge/releases';

export default function About() {
    const version = useConsoleVersion();

    return (
        <div className='mx-auto max-w-3xl space-y-5 pt-2'>
            <div className='flex flex-col mt-6 mb-8'>
                <img alt='Goveto Edge' className='h-20 w-20 shrink-0' src='/goveto.svg' />
                <h1 className='mt-4 text-2xl font-bold tracking-tight' translate='no'>
                    Goveto Edge
                </h1>
                <p className='mt-1.5 text-sm text-muted'>
                    Self-hosted edge CDN control plane for managing nodes, sites, TLS certificates,
                    DNS, and real-time analytics.
                </p>
            </div>

            <ContentCard noPadding title='Instance & project'>
                <dl className='divide-y divide-border text-sm'>
                    <div className='flex items-center justify-between gap-4 px-4 py-3 sm:px-5'>
                        <dt className='text-muted'>Version</dt>
                        <dd className='font-mono tabular'>{version ?? 'Loading…'}</dd>
                    </div>
                    <div className='flex items-center justify-between gap-4 px-4 py-3 sm:px-5'>
                        <dt className='text-muted'>Docs</dt>
                        <dd>
                            <a
                                className='inline-flex items-center gap-1.5 font-medium text-accent hover:underline'
                                href={docsURL}
                                rel='noreferrer'
                                target='_blank'
                            >
                                <span>#</span>
                                <ExternalLink aria-hidden='true' className='h-3.5 w-3.5' />
                            </a>
                        </dd>
                    </div>
                    <div className='flex items-center justify-between gap-4 px-4 py-3 sm:px-5'>
                        <dt className='text-muted'>Repository</dt>
                        <dd>
                            <a
                                className='inline-flex items-center gap-1.5 font-medium text-accent hover:underline'
                                href={repositoryURL}
                                rel='noreferrer'
                                target='_blank'
                            >
                                <span>goveto-labs/goveto-edge</span>
                                <ExternalLink aria-hidden='true' className='h-3.5 w-3.5' />
                            </a>
                        </dd>
                    </div>
                    <div className='flex items-center justify-between gap-4 px-4 py-3 sm:px-5'>
                        <dt className='text-muted'>Releases</dt>
                        <dd>
                            <a
                                className='inline-flex items-center gap-1.5 font-medium text-accent hover:underline'
                                href={releasesURL}
                                rel='noreferrer'
                                target='_blank'
                            >
                                <span>GitHub Releases</span>
                                <ExternalLink aria-hidden='true' className='h-3.5 w-3.5' />
                            </a>
                        </dd>
                    </div>
                </dl>
            </ContentCard>
        </div>
    );
}
