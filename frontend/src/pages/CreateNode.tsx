import type {
    ClusterGroup,
    ClusterRegion,
    DNSLine,
    NodeSSH,
    SSHCredential,
    SSHCredentialWriteRequest,
} from '@/api';

import { Button, Input } from '@heroui/react';
import {
    ArrowLeft,
    Check,
    ChevronDown,
    ChevronRight,
    Plus,
    Server,
    Trash2,
    Users,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { ApiError, clusterApi, nodesApi, sshCredentialsApi } from '@/api';
import { ContentCard } from '@/components/ContentCard.tsx';
import { FormError } from '@/components/FormField.tsx';
import { FormRow } from '@/components/FormRow.tsx';
import { PageHeader } from '@/components/PageHeader.tsx';
import { SearchableMultiAddField } from '@/components/SearchableMultiAddField.tsx';
import { SSHCredentialDialog } from '@/components/SSHCredentialDialog.tsx';
import { SSHCredentialSelect } from '@/components/SSHCredentialSelect.tsx';
import { useCluster } from '@/hooks/useCluster.ts';
import { canManageCluster } from '@/utils/rbac.ts';

type CreationMode = 'single' | 'batch';

function SectionHeader({ number, title }: { number: number; title: string }) {
    return (
        <div className='flex items-center gap-3 border-b border-border bg-surface-secondary/30 px-6 py-3'>
            <span className='flex h-6 w-6 items-center justify-center rounded-full bg-accent text-xs font-semibold text-accent-foreground tabular'>
                {number}
            </span>
            <span className='text-sm font-semibold'>{title}</span>
        </div>
    );
}

function ModeTabs({
    mode,
    onChange,
}: {
    mode: CreationMode;
    onChange: (mode: CreationMode) => void;
}) {
    return (
        <div className='flex flex-col gap-1'>
            <button
                aria-pressed={mode === 'single'}
                className={`flex items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors cursor-pointer ${
                    mode === 'single'
                        ? 'bg-surface-secondary text-foreground'
                        : 'text-muted hover:bg-surface-secondary hover:text-foreground'
                }`}
                onClick={() => onChange('single')}
                type='button'
            >
                <Server aria-hidden='true' className='h-4 w-4' />
                Single node
            </button>
            <button
                aria-pressed={mode === 'batch'}
                className={`flex items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors cursor-pointer ${
                    mode === 'batch'
                        ? 'bg-surface-secondary text-foreground'
                        : 'text-muted hover:bg-surface-secondary hover:text-foreground'
                }`}
                onClick={() => onChange('batch')}
                type='button'
            >
                <Users aria-hidden='true' className='h-4 w-4' />
                Batch create
            </button>
        </div>
    );
}

export default function CreateNode() {
    const navigate = useNavigate();
    const { clusterId, clusters } = useCluster();
    const cluster = useMemo(() => clusterApi(clusterId), [clusterId]);
    const nodeApi = useMemo(() => nodesApi(clusterId), [clusterId]);
    const credentialApi = useMemo(() => sshCredentialsApi(clusterId), [clusterId]);

    const [mode, setMode] = useState<CreationMode>('single');
    const [dnsLines, setDnsLines] = useState<DNSLine[]>([]);
    const [groups, setGroups] = useState<ClusterGroup[]>([]);
    const [regions, setRegions] = useState<ClusterRegion[]>([]);
    const [sshCredentials, setSSHCredentials] = useState<SSHCredential[]>([]);
    const [credentialDialogOpen, setCredentialDialogOpen] = useState(false);
    const [error, setError] = useState('');
    const isOwner = canManageCluster(clusters.find((item) => item.id === clusterId)?.role);

    const [submitting, setSubmitting] = useState(false);
    const [submitError, setSubmitError] = useState('');
    const [name, setName] = useState('');
    const idRef = useRef(0);
    const [addresses, setAddresses] = useState<{ id: number; value: string }[]>([
        { id: idRef.current++, value: '' },
    ]);
    const [dnsLineIds, setDnsLineIds] = useState<Set<string>>(new Set());
    const [groupIds, setGroupIds] = useState<Set<string>>(new Set());
    const [regionIds, setRegionIds] = useState<Set<string>>(new Set());
    const [sshExpanded, setSshExpanded] = useState(true);
    const [sshIp, setSshIp] = useState('');
    const [sshPort, setSshPort] = useState('22');
    const [sshCredentialId, setSSHCredentialId] = useState('');
    const [testingConnection, setTestingConnection] = useState(false);
    const [confirmedKey, setConfirmedKey] = useState(false);
    const [testedSSHFingerprint, setTestedSSHFingerprint] = useState('');
    const [sshTestAttemptFingerprint, setSSHTestAttemptFingerprint] = useState('');
    const [sshTestMessage, setSSHTestMessage] = useState('');
    const [sshTestError, setSSHTestError] = useState('');
    const [sshTestHostKey, setSSHTestHostKey] = useState<{
        type: string;
        fingerprint: string;
    } | null>(null);
    const sshPayload = useMemo<NodeSSH>(
        () => ({
            entry_ip: sshIp.trim(),
            port: Number(sshPort) || 22,
            credential_id: sshCredentialId,
        }),
        [sshCredentialId, sshIp, sshPort]
    );
    const sshFingerprint = useMemo(() => JSON.stringify(sshPayload), [sshPayload]);
    const sshFingerprintRef = useRef(sshFingerprint);
    sshFingerprintRef.current = sshFingerprint;
    const sshConnectionVerified = testedSSHFingerprint === sshFingerprint;
    const dnsLineOptions = useMemo(
        () =>
            dnsLines.map((line) => ({
                id: line.id,
                name: line.name,
                detail: line.providerCode,
            })),
        [dnsLines]
    );
    const groupOptions = useMemo(
        () => groups.map((group) => ({ id: group.id, name: group.name })),
        [groups]
    );
    const regionOptions = useMemo(
        () => regions.map((region) => ({ id: region.id, name: region.name })),
        [regions]
    );

    const createGroupOption = useCallback(
        async (groupName: string) => {
            const created = await cluster.createGroup(groupName);
            setGroups((current) =>
                [...current.filter((group) => group.id !== created.id), created].sort((a, b) =>
                    a.name.localeCompare(b.name)
                )
            );
            return { id: created.id, name: created.name };
        },
        [cluster]
    );

    const createRegionOption = useCallback(
        async (regionName: string) => {
            const created = await cluster.createRegion(regionName);
            setRegions((current) =>
                [...current.filter((region) => region.id !== created.id), created].sort((a, b) =>
                    a.name.localeCompare(b.name)
                )
            );
            return { id: created.id, name: created.name };
        },
        [cluster]
    );

    const loadOptions = useCallback(async () => {
        if (!clusterId) return;
        try {
            const [d, g, r, credentials] = await Promise.all([
                cluster.dnsLines(),
                cluster.groups(),
                cluster.regions(),
                credentialApi.list(),
            ]);
            setDnsLines(d);
            setGroups(g);
            setRegions(r);
            setSSHCredentials(credentials);
            setSSHCredentialId((current) =>
                credentials.some((credential) => credential.id === current)
                    ? current
                    : credentials[0]?.id || ''
            );
            setError('');
        } catch (err) {
            setError(err instanceof ApiError ? err.message : 'Failed to load options');
        }
    }, [cluster, clusterId, credentialApi]);

    useEffect(() => {
        loadOptions();
    }, [loadOptions]);

    const handleAddAddress = () =>
        setAddresses((prev) => [...prev, { id: idRef.current++, value: '' }]);
    const handleRemoveAddress = (id: number) => {
        setAddresses((prev) => prev.filter((item) => item.id !== id));
    };
    const handleAddressChange = (id: number, value: string) => {
        setAddresses((prev) => prev.map((item) => (item.id === id ? { ...item, value } : item)));
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!clusterId) return;
        if (!sshConnectionVerified || !confirmedKey || !sshTestHostKey) {
            setSubmitError('Preview and verify the host key before creating the node.');
            return;
        }
        setSubmitting(true);
        setSubmitError('');
        try {
            const created = await nodeApi.create({
                name,
                addresses: addresses.map((item) => item.value).filter(Boolean),
                dns_line_ids: Array.from(dnsLineIds),
                group_ids: Array.from(groupIds),
                region_ids: Array.from(regionIds),
                ssh: { ...sshPayload, expected_fingerprint: sshTestHostKey.fingerprint },
            });
            navigate(`/nodes/${created.id}/installation?track=1`);
        } catch (err) {
            setSubmitError(err instanceof ApiError ? err.message : 'Failed to create node');
        } finally {
            setSubmitting(false);
        }
    };

    const testSSHConnection = async () => {
        if (!clusterId || testingConnection) return;
        const fingerprint = sshFingerprint;
        setConfirmedKey(false);
        setTestingConnection(true);
        setTestedSSHFingerprint('');
        setSSHTestAttemptFingerprint(fingerprint);
        setSSHTestMessage('');
        setSSHTestError('');
        setSSHTestHostKey(null);
        try {
            const result = await nodeApi.testConnection(sshPayload);
            if (fingerprint !== sshFingerprintRef.current) return;
            setTestedSSHFingerprint(fingerprint);
            setSSHTestMessage(`Host key received. No credentials sent.`);
            setSSHTestHostKey(
                result.host_key_fingerprint
                    ? {
                          type: result.host_key_type || '',
                          fingerprint: result.host_key_fingerprint,
                      }
                    : null
            );
        } catch (testError) {
            setTestedSSHFingerprint('');
            setSSHTestError(
                testError instanceof ApiError ? testError.message : 'Failed to preview SSH host key'
            );
        } finally {
            setTestingConnection(false);
        }
    };

    if (!clusterId) {
        return (
            <div className='space-y-6'>
                <PageHeader
                    subtitle='Add an edge node and configure SSH access.'
                    title='Create node'
                />
                <ContentCard className='p-8 text-center'>
                    <div className='text-sm text-muted'>Select a cluster to create a node.</div>
                </ContentCard>
            </div>
        );
    }

    return (
        <div className='space-y-6'>
            <PageHeader
                actions={
                    <Button variant='ghost' onPress={() => navigate('/nodes')}>
                        <ArrowLeft aria-hidden='true' className='mr-1.5 h-4 w-4' />
                        Back to nodes
                    </Button>
                }
                subtitle='Add an edge node and configure SSH access for remote management.'
                title='Create node'
            />

            {error && <FormError message={error} />}

            {mode === 'batch' ? (
                <ContentCard className='p-8 text-center'>
                    <div className='space-y-3'>
                        <Users aria-hidden='true' className='mx-auto h-10 w-10 text-muted' />
                        <div className='text-sm font-medium'>Batch creation is coming soon</div>
                        <p className='text-xs text-muted'>Use single-node creation for now.</p>
                        <Button size='sm' variant='primary' onPress={() => setMode('single')}>
                            Back to single node
                        </Button>
                    </div>
                </ContentCard>
            ) : (
                <form onSubmit={handleSubmit}>
                    <div className='grid grid-cols-1 gap-6 lg:grid-cols-[200px_1fr]'>
                        <div className='hidden lg:block'>
                            <ModeTabs mode={mode} onChange={setMode} />
                        </div>

                        <div className='space-y-6'>
                            <ContentCard className='overflow-visible p-0' noPadding>
                                <SectionHeader number={1} title='Node information' />

                                <div className='px-6 py-2'>
                                    {submitError && (
                                        <div className='mb-4'>
                                            <FormError message={submitError} />
                                        </div>
                                    )}

                                    <FormRow htmlFor='node-name' label='Node name' required>
                                        <Input
                                            autoComplete='off'
                                            autoFocus
                                            id='node-name'
                                            required
                                            spellCheck={false}
                                            variant='secondary'
                                            value={name}
                                            onChange={(e) => setName(e.target.value)}
                                        />
                                    </FormRow>

                                    <FormRow label='IP addresses' required>
                                        <div className='space-y-2'>
                                            {addresses.map((item, index) => (
                                                <div
                                                    key={item.id}
                                                    className='flex items-center gap-2'
                                                >
                                                    <Input
                                                        aria-label={`IP address ${index + 1}`}
                                                        autoComplete='off'
                                                        className='flex-1'
                                                        required={index === 0}
                                                        spellCheck={false}
                                                        variant='secondary'
                                                        value={item.value}
                                                        onChange={(e) =>
                                                            handleAddressChange(
                                                                item.id,
                                                                e.target.value
                                                            )
                                                        }
                                                    />
                                                    {addresses.length > 1 && (
                                                        <Button
                                                            isIconOnly
                                                            aria-label='Remove address'
                                                            className='shrink-0 text-muted'
                                                            size='sm'
                                                            variant='ghost'
                                                            onPress={() =>
                                                                handleRemoveAddress(item.id)
                                                            }
                                                        >
                                                            <Trash2
                                                                aria-hidden='true'
                                                                className='h-4 w-4'
                                                            />
                                                        </Button>
                                                    )}
                                                </div>
                                            ))}
                                            <Button
                                                className='w-fit gap-1'
                                                size='sm'
                                                variant='ghost'
                                                onPress={handleAddAddress}
                                            >
                                                <Plus aria-hidden='true' className='h-4 w-4' />
                                                Add address
                                            </Button>
                                        </div>
                                    </FormRow>

                                    <FormRow
                                        hint='Select the DNS routing lines served by this node.'
                                        label='DNS lines'
                                    >
                                        <SearchableMultiAddField
                                            addLabel='Add DNS line'
                                            dialogTitle='Add DNS lines'
                                            itemLabel='DNS line'
                                            options={dnsLineOptions}
                                            searchPlaceholder='Search by name or provider code…'
                                            selected={dnsLineIds}
                                            onChange={setDnsLineIds}
                                        />
                                    </FormRow>

                                    <FormRow
                                        hint='Groups help organize nodes for filtering and cache routing. A node can belong to multiple groups.'
                                        label='Groups'
                                    >
                                        <SearchableMultiAddField
                                            addLabel='Add group'
                                            createOption={createGroupOption}
                                            dialogTitle='Add groups'
                                            itemLabel='group'
                                            options={groupOptions}
                                            searchPlaceholder='Search groups…'
                                            selected={groupIds}
                                            onChange={setGroupIds}
                                        />
                                    </FormRow>

                                    <FormRow
                                        hint='Regions support geographic reporting and routing. A node may belong to multiple regions.'
                                        label='Regions'
                                    >
                                        <SearchableMultiAddField
                                            addLabel='Add region'
                                            createOption={createRegionOption}
                                            dialogTitle='Add regions'
                                            itemLabel='region'
                                            options={regionOptions}
                                            searchPlaceholder='Search regions…'
                                            selected={regionIds}
                                            onChange={setRegionIds}
                                        />
                                    </FormRow>
                                </div>
                            </ContentCard>

                            <ContentCard className='overflow-visible p-0' noPadding>
                                <button
                                    aria-expanded={sshExpanded}
                                    className='flex w-full items-center justify-between border-b border-border bg-surface-secondary/30 px-6 py-3 text-left'
                                    onClick={() => setSshExpanded((v) => !v)}
                                    type='button'
                                >
                                    <div className='flex items-center gap-3'>
                                        <span className='flex h-6 w-6 items-center justify-center rounded-full bg-accent text-xs font-semibold text-accent-foreground tabular'>
                                            2
                                        </span>
                                        <span className='text-sm font-semibold'>SSH access</span>
                                    </div>
                                    {sshExpanded ? (
                                        <ChevronDown
                                            aria-hidden='true'
                                            className='h-4 w-4 text-muted'
                                        />
                                    ) : (
                                        <ChevronRight
                                            aria-hidden='true'
                                            className='h-4 w-4 text-muted'
                                        />
                                    )}
                                </button>

                                {sshExpanded && (
                                    <div className='px-6 py-2'>
                                        <FormRow
                                            hint='For example, 192.168.1.100 or 2001:db8::10. Used to install the edge agent remotely.'
                                            htmlFor='node-ssh-ip'
                                            label='SSH host'
                                            required
                                        >
                                            <Input
                                                autoComplete='off'
                                                id='node-ssh-ip'
                                                required
                                                className='w-full'
                                                spellCheck={false}
                                                variant='secondary'
                                                value={sshIp}
                                                onChange={(e) => setSshIp(e.target.value)}
                                            />
                                        </FormRow>

                                        <FormRow htmlFor='node-ssh-port' label='SSH port' required>
                                            <Input
                                                id='node-ssh-port'
                                                required
                                                type='number'
                                                className='w-full'
                                                variant='secondary'
                                                value={sshPort}
                                                onChange={(e) => setSshPort(e.target.value)}
                                            />
                                        </FormRow>

                                        <FormRow
                                            hint='Credentials are encrypted and managed from the SSH credentials page.'
                                            htmlFor='node-ssh-credential'
                                            label='SSH credential'
                                            required
                                        >
                                            <SSHCredentialSelect
                                                credentials={sshCredentials}
                                                id='node-ssh-credential'
                                                value={sshCredentialId}
                                                onAdd={
                                                    isOwner
                                                        ? () => setCredentialDialogOpen(true)
                                                        : undefined
                                                }
                                                onChange={setSSHCredentialId}
                                            />
                                            {sshCredentials.length === 0 && (
                                                <p className='mt-2 text-xs text-warning'>
                                                    {isOwner
                                                        ? 'Add an SSH credential before creating a node.'
                                                        : 'Ask the cluster owner to add an SSH credential.'}
                                                </p>
                                            )}
                                        </FormRow>

                                        <div className='border-t border-border py-4'>
                                            <div className='flex flex-wrap items-center gap-3'>
                                                <Button
                                                    isDisabled={
                                                        testingConnection ||
                                                        !sshIp.trim() ||
                                                        !sshCredentialId
                                                    }
                                                    type='button'
                                                    variant='secondary'
                                                    onPress={() => void testSSHConnection()}
                                                >
                                                    {testingConnection
                                                        ? 'Reading host key…'
                                                        : 'Preview SSH host key'}
                                                </Button>
                                                {sshConnectionVerified && (
                                                    <span className='inline-flex items-center gap-1.5 text-sm text-success'>
                                                        <Check
                                                            aria-hidden='true'
                                                            className='h-4 w-4'
                                                        />
                                                        {sshTestMessage}
                                                    </span>
                                                )}
                                            </div>
                                            {sshConnectionVerified && sshTestHostKey && (
                                                <div className='mt-3 rounded-xl border border-border bg-surface-secondary/30 px-4 py-3'>
                                                    <div className='text-xs font-medium text-muted'>
                                                        Server host key
                                                        {sshTestHostKey.type
                                                            ? ` · ${sshTestHostKey.type}`
                                                            : ''}
                                                    </div>
                                                    <div className='mt-1 break-all font-mono text-xs'>
                                                        {sshTestHostKey.fingerprint}
                                                    </div>
                                                    <p className='mt-1.5 text-xs leading-5 text-muted'>
                                                        Verify this fingerprint on the server before
                                                        creating the node (for example, with{' '}
                                                        <span className='font-mono'>
                                                            ssh-keygen -lf
                                                            /etc/ssh/ssh_host_ed25519_key.pub
                                                        </span>
                                                        ). It is saved on first install and checked
                                                        on every connection.
                                                    </p>
                                                    <label className='mt-2 flex items-center gap-2 text-sm'>
                                                        <input
                                                            type='checkbox'
                                                            checked={confirmedKey}
                                                            onChange={(event) =>
                                                                setConfirmedKey(
                                                                    event.target.checked
                                                                )
                                                            }
                                                        />
                                                        I verified this fingerprint on the server.
                                                    </label>
                                                </div>
                                            )}
                                            {sshTestAttemptFingerprint === sshFingerprint &&
                                                sshTestError && (
                                                    <div className='mt-3'>
                                                        <FormError message={sshTestError} />
                                                    </div>
                                                )}
                                            {testedSSHFingerprint && !sshConnectionVerified && (
                                                <p className='mt-2 text-sm text-warning'>
                                                    SSH settings changed. Preview the key again
                                                    before creating the node.
                                                </p>
                                            )}
                                        </div>
                                    </div>
                                )}
                            </ContentCard>

                            <div className='flex items-center gap-2 justify-end'>
                                <Button
                                    type='button'
                                    variant='ghost'
                                    onPress={() => navigate('/nodes')}
                                >
                                    Cancel
                                </Button>
                                <Button
                                    isDisabled={
                                        submitting || !sshConnectionVerified || !confirmedKey
                                    }
                                    type='submit'
                                    variant='primary'
                                >
                                    {submitting ? 'Creating…' : 'Create node'}
                                </Button>
                            </div>
                        </div>
                    </div>
                </form>
            )}
            <SSHCredentialDialog
                isOpen={credentialDialogOpen}
                onOpenChange={setCredentialDialogOpen}
                onSave={(payload: SSHCredentialWriteRequest) => credentialApi.create(payload)}
                onSaved={(credential) => {
                    setSSHCredentials((current) => [
                        credential,
                        ...current.filter((item) => item.id !== credential.id),
                    ]);
                    setSSHCredentialId(credential.id);
                }}
            />
        </div>
    );
}
