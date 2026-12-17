export interface User {
    id: string;
    email: string;
    name: string;
    role: string;
    status: string;
    totp_enabled?: boolean;
    totp_required?: boolean;
}

export interface LoginRequest {
    email: string;
    password: string;
    code?: string;
}

export interface RegisterRequest {
    email: string;
    password: string;
    name: string;
    captcha_token: string;
}

export interface InitializeRequest {
    initialization_token: string;
    email: string;
    password: string;
    name: string;
    agent_gateway_public_address: string;
}

export interface AdminSettings {
    agent_gateway_public_address: string;
    http_proxy: HTTPProxySettings;
    authentication: AuthenticationSettings;
    job_retention: JobRetentionSettings;
    agent_auto_upgrade_enabled: boolean;
    metrics_enabled: boolean;
    metrics_token_configured: boolean;
    restart_required: boolean;
    restarting: boolean;
}

export interface ReleaseUpdateStatus {
    current_version: string;
    latest_version?: string;
    update_available: boolean;
    image?: string;
    release_url?: string;
    release_name?: string;
    published_at?: string;
    checked_at: string;
    error?: string;
}

export interface JobRetentionSettings {
    history_days: number;
    versions_per_site: number;
}

export interface HTTPProxySettings {
    trust_all: boolean;
    client_ip_headers: string[];
}

export type AuthenticationProviderType = 'OIDC' | 'OAUTH2';

export interface AuthenticationProviderSettings {
    id: string;
    type: AuthenticationProviderType;
    preset: string;
    enabled: boolean;
    provider_name: string;
    issuer_url: string;
    authorization_url: string;
    token_url: string;
    user_info_url: string;
    email_url: string;
    client_id: string;
    client_secret_configured: boolean;
    redirect_url: string;
    scopes: string[];
    auto_create_users: boolean;
}

export interface AuthenticationSettings {
    local_login_enabled: boolean;
    require_totp: boolean;
    registration: RegistrationSettings;
    providers: AuthenticationProviderSettings[];
}

export interface RegistrationSettings {
    enabled: boolean;
    captcha_provider: 'cloudflare' | 'recaptcha' | '';
    captcha_site_key: string;
    captcha_secret_configured: boolean;
}

export interface UpdateAdminSettings
    extends Omit<
        AdminSettings,
        | 'restart_required'
        | 'restarting'
        | 'authentication'
        | 'metrics_token_configured'
        | 'metrics_enabled'
    > {
    metrics_enabled?: boolean;
    metrics_token?: string;
    authentication: AuthenticationSettings & {
        registration: RegistrationSettings & { captcha_secret?: string };
        providers: Array<AuthenticationProviderSettings & { client_secret?: string }>;
    };
    restart: boolean;
}

export interface AuthMethods {
    local_login_enabled: boolean;
    registration_enabled: boolean;
    providers: Array<{
        id: string;
        type: AuthenticationProviderType;
        enabled: boolean;
        provider_name: string;
        start_url: string;
    }>;
}

export interface ExternalAuthStartResponse {
    authorization_url: string;
}

export interface InitializationStatus {
    initialized: boolean;
}

export interface RegistrationConfig {
    enabled: boolean;
    captcha?: {
        provider: string;
        site_key: string;
    };
}

export interface TOTPSetup {
    secret: string;
    uri: string;
}

export interface TOTPMutationRequest {
    password: string;
    code: string;
    secret?: string;
}

export interface RecoveryCodesResponse {
    recovery_codes: string[];
}

export interface DNSLine {
    id: string;
    name: string;
    providerCode: string;
}

export type DNSProviderType = 'ALIYUN' | 'CLOUDFLARE';
export type DNSProviderKind = 'ENDPOINT' | 'ACME';
export type DNSPlacement = 'ALL' | 'PRIMARY_BACKUP';

export interface DNSProviderDomain {
    name: string;
    id?: string;
}

export interface DNSZone {
    id: string;
    kind: DNSProviderKind;
    type: DNSProviderType;
    zone: string;
    zone_id: string | null;
    default_ttl: number;
    proxied: boolean;
    placement: DNSPlacement;
    enabled: boolean;
    credentials_configured: boolean;
    created_at: string;
    updated_at: string;
}

export interface DNSConfigResponse {
    primary_hostname: string | null;
    provider: {
        id?: string;
        kind?: DNSProviderKind;
        type: DNSProviderType;
        zone: string;
        zone_id: string | null;
        default_ttl: number;
        proxied: boolean;
        placement: DNSPlacement;
        enabled: boolean;
        credentials_configured: boolean;
    } | null;
    zones: DNSZone[];
}

export interface DNSManagedRecord {
    id: string;
    hostname: string;
    type: 'A' | 'AAAA' | 'CNAME';
    value: string;
    status: string;
    dnsLineId: string | null;
    dnsLineKey: string;
    providerRecordId: string | null;
    lastError: string | null;
    lastSyncedAt: string | null;
}

export interface DNSSyncJob {
    id: string;
    action: string;
    status: string;
    attempts: number;
    maxAttempts: number;
    resultJson: { error?: string } | null;
    createdAt: string;
}

export type ClusterRole = 'VIEWER' | 'OPERATOR' | 'OWNER' | 'ADMIN';

export interface ClusterChoice {
    id: string;
    name: string;
    role: ClusterRole;
    created_at: string;
}

export interface ClusterListResponse {
    clusters: ClusterChoice[];
    selected_cluster_id: string;
    requires_cluster: boolean;
}

export interface ClusterGroup {
    id: string;
    name: string;
}

export interface ClusterRegion {
    id: string;
    name: string;
}

export interface ClusterMember {
    cluster_id: string;
    user_id: string;
    email: string;
    name: string;
    status: UserStatus;
    permission: ClusterRole;
    created_at: string;
}

export type UserStatus = 'ACTIVE' | 'DISABLED';

export interface PlatformUser {
    id: string;
    email: string;
    name: string;
    role: 'ADMIN' | 'OPERATOR' | 'VIEWER';
    status: UserStatus;
    totp_enabled: boolean;
    last_login_at?: string;
    created_at: string;
    updated_at: string;
}

export interface PlatformUserList {
    items: PlatformUser[];
    total: number;
    page: number;
    page_size: number;
}

export type ApiKeyPermission =
    'cluster.read' | 'site.write' | 'site.delete' | 'site.publish' | 'cache.operate';

export type ApiKeyStatus = 'ACTIVE' | 'DISABLED';

export interface ClusterApiKey {
    id: string;
    name: string;
    prefix: string;
    permissions: ApiKeyPermission[];
    status: ApiKeyStatus;
    expires_at?: string;
    revoked_at?: string;
    last_used_at?: string;
    last_used_ip?: string;
    created_by: string;
    created_at: string;
    updated_at: string;
}

export interface ClusterApiKeyList {
    items: ClusterApiKey[];
    total: number;
    page: number;
    page_size: number;
}

export interface ClusterApiKeyCreated extends ClusterApiKey {
    token: string;
}

export interface AuditUserSummary {
    id: string;
    email: string;
    name: string;
}

export interface AuditEvent {
    id: string;
    actor_id?: string;
    actor: string;
    user?: AuditUserSummary;
    source_ip: string;
    user_agent: string;
    action: string;
    resource_type: string;
    resource_id: string;
    before?: unknown;
    after?: unknown;
    request_id: string;
    result: string;
    failure_reason?: string;
    created_at: string;
}

export interface AuditEventList {
    items: AuditEvent[];
    total: number;
    page: number;
    page_size: number;
}

export interface NotificationChannel {
    id: string;
    name: string;
    service: string;
    masked_url: string;
    enabled: boolean;
    url_configured: boolean;
    created_at: string;
    updated_at: string;
}

export interface NotificationChannelInput {
    name: string;
    url?: string;
    enabled: boolean;
}

export type LogpushLogType = 'access' | 'caddy' | 'node_runtime' | 'origin_health';

export interface LogpushDestination {
    id: string;
    name: string;
    type: string;
    brokers: string[];
    topic: string;
    log_types: LogpushLogType[];
    tls_enabled: boolean;
    sasl_mechanism: string;
    credentials_configured: boolean;
    enabled: boolean;
    created_at: string;
    updated_at: string;
}

export interface LogpushDestinationInput {
    name: string;
    brokers?: string;
    topic?: string;
    log_types?: LogpushLogType[];
    tls_enabled?: boolean;
    sasl_mechanism?: string;
    username?: string;
    password?: string;
    enabled: boolean;
}

export interface NodeAddress {
    id: string;
    address: string;
}

export type SSHAuthType = 'PASSWORD' | 'PRIVATE_KEY';

export interface SSHCredential {
    id: string;
    name: string;
    username: string;
    auth_type: SSHAuthType;
    node_count: number;
    created_at: string;
    updated_at: string;
}

export interface SSHCredentialNode {
    id: string;
    name: string;
    status: string;
}

export interface SSHCredentialWriteRequest {
    name: string;
    username: string;
    auth_type: SSHAuthType;
    password?: string;
    private_key?: string;
    passphrase?: string;
}

export interface NodeSSH {
    expected_fingerprint?: string;
    entry_ip: string;
    port: number;
    credential_id: string;
}

export interface SSHConnectionTestResponse {
    ok: boolean;
    architecture: string;
    host_key_type?: string;
    host_key_fingerprint?: string;
}

export interface NodeSSHHostKey {
    keyType: string;
    publicKey: string;
    fingerprintSha256: string;
    firstSeenAt: string;
    lastVerifiedAt: string;
}

export interface NodeSSHHostKeyPreview {
    keyType: string;
    publicKey: string;
    fingerprintSha256: string;
    pinnedFingerprintSha256?: string;
    matchesPin: boolean;
}

export const SSH_HOST_KEY_CHANGED_CODE = 'ssh_host_key_changed';
export const SSH_HOST_KEY_REQUIRED_CODE = 'ssh_host_key_required';

export interface NodeCacheConfig {
    cache_directory: string;
    auto_max_size: boolean;
    max_size_bytes: number;
    max_disk_usage_percent: number;
    debug_mode: boolean;
}

export interface NodeHardwareProfile {
    architecture: string;
    cpu_model: string;
    cache_disk_write_bytes_per_second?: number;
    benchmark_bytes?: number;
    benchmark_duration_ms?: number;
    measured_at: string;
}

export interface AgentUpgrade {
    id: string;
    target_version: string;
    status: string;
    attempts: number;
    max_attempts: number;
    next_attempt_at: string;
    cancel_requested_at?: string;
    error?: string;
    created_at: string;
    updated_at: string;
}

export interface SiteConfigVersion {
    site_id: string;
    version: number;
    status: string;
}

export interface Node {
    id: string;
    name: string;
    status: string;
    version?: string;
    heartbeatAt?: string;
    createdAt: string;
    updatedAt: string;
    installError?: string;
    sshCredentialId?: string;
    sshHost?: string;
    sshPort?: number;
    sshHostKey?: NodeSSHHostKey;
    redisAvailable?: boolean;
    redisStatusError?: string;
    dnsPriority: number;
    onlineSince?: string;
    addresses: NodeAddress[];
    dnsLines?: Array<{ nodeId: string; dnsLineId: string }>;
    groupMemberships?: Array<{ nodeId: string; groupId: string }>;
    regionMemberships?: Array<{ nodeId: string; regionId: string }>;
    siteConfigVersions?: SiteConfigVersion[];
    cacheConfig?: NodeCacheConfig;
    hardwareProfile?: NodeHardwareProfile;
    agentUpgrade?: AgentUpgrade;
}

export interface NodeStatusResponse {
    id: string;
    status: string;
    message?: string;
}
export interface NodeDNSLinesResponse {
    node_id: string;
    dns_line_ids: string[];
}
export interface NodeDNSPriorityResponse {
    node_id: string;
    priority: number;
}
export interface NodeCacheUpdateResponse {
    cache_config: NodeCacheConfig;
    synced: boolean;
    sync_error?: string;
}

export interface NodeInstallationInfo {
    node_id: string;
    status: string;
    install_error?: string;
    identity_json?: string;
    identity_available: boolean;
    service_unit: string;
    architectures: string[];
}

export interface NodeRequestLog {
    event_time: string;
    source_log_id: number;
    request_id: string;
    node_id: string;
    site_id?: string;
    config_version: number;
    hostname: string;
    method: string;
    scheme: string;
    protocol: string;
    path: string;
    query_string: string;
    client_ip: string;
    country?: string;
    region?: string;
    status_code: number;
    request_header_bytes: number;
    request_body_bytes: number;
    response_header_bytes: number;
    response_body_bytes: number;
    duration_us: number;
    upstream_address: string;
    upstream_status: number;
    handler_error?: string;
    cache_status: string;
    content_type: string;
    file_extension: string;
    referer: string;
    user_agent: string;
    waf_action?: string;
    waf_rule_id?: string;
    waf_source?: string;
    waf_match?: string;
    waf_tags?: string;
}

export interface RequestLogPage {
    items: NodeRequestLog[];
    page: number;
    page_size: number;
    total: number;
}

export interface WAFRuleStat {
    rule_id: string;
    action: string;
    source: string;
    match: string;
    requests: number;
    unique_ips: number;
    last_seen: string;
}

export interface WAFPoint {
    bucket: string;
    hits: number;
}

export interface WAFTrafficResponse {
    period: string;
    granularity: string;
    series: WAFPoint[];
}

export interface CreateNodeRequest {
    name: string;
    addresses: string[];
    dns_line_ids: string[];
    group_ids: string[];
    region_ids: string[];
    ssh: NodeSSH;
}

export interface SiteOrigin {
    protocol: 'HTTP' | 'HTTPS';
    address: string;
    host_header?: string;
    weight?: number;
    priority?: number;
}

export interface Site {
    id: string;
    name: string;
    domains: string[];
    certificate_ids: string[];
    origins: SiteOrigin[];
    status: string;
    publish_job?: PublishJob;
    publish_error?: string;
}

export interface SiteCreateResponse {
    id: string;
    name: string;
    status: string;
    publish_job?: PublishJob;
    publish_error?: string;
}
export interface SiteSummary {
    id: string;
    name: string;
    status: string;
    domains: string[];
    certificate_count: number;
    bandwidth_bps: number;
    qps: number;
    version: number;
    updated_at: string;
}
export interface SiteDetails extends SiteSummary {
    cluster_id: string;
    certificate_ids: string[];
    origins: SiteOrigin[];
    created_at: string;
}
export interface UpdateSiteRequest {
    name?: string;
    cluster_id?: string;
    certificate_ids?: string[];
    domains?: string[];
    origins?: SiteOrigin[];
}
export interface SiteListenerUpdateResponse {
    listener: SiteListenerConfig;
    publish_job?: PublishJob;
    publish_error?: string;
}
export interface SiteCacheUpdateResponse {
    cache: CachePolicy;
    publish_job?: PublishJob;
    publish_error?: string;
}
export interface SiteCompressionUpdateResponse {
    compression: CompressionPolicy;
    publish_job?: PublishJob;
    publish_error?: string;
}

export interface HeaderRule {
    operation: 'SET' | 'ADD' | 'DELETE';
    name: string;
    value?: string;
}

export interface DeliveryOrigin {
    protocol: 'http' | 'https';
    address: string;
    host_header?: string;
    weight?: number;
}

export interface PathOriginPool {
    name: string;
    paths: string[];
    scheduler?: string;
    origins: DeliveryOrigin[];
}

export interface TrafficSplitRule {
    name: string;
    pool: string;
    header_name?: string;
    cookie_name?: string;
    value?: string;
    percentage?: number;
}

export interface DeliveryPolicy {
    request_headers: HeaderRule[];
    response_headers: HeaderRule[];
    rewrites: Array<{ path: string; replacement: string }>;
    redirects: Array<{ path: string; location: string; status: number }>;
    cors: {
        enabled: boolean;
        allow_origins: string[];
        allow_methods: string[];
        allow_headers: string[];
        expose_headers: string[];
        allow_credentials: boolean;
        max_age_seconds: number;
    };
    protocols: { websocket: boolean; grpc: boolean; http_upgrade: boolean };
    error_pages: Array<{ statuses: number[]; content_type?: string; body: string }>;
    origin_prefix: string;
    origin_pools: PathOriginPool[];
    splits: TrafficSplitRule[];
    maintenance: { enabled: boolean; status: number; content_type: string; body: string };
}

export interface SiteDeliveryUpdateResponse {
    delivery: DeliveryPolicy;
    publish_job?: PublishJob;
    publish_error?: string;
}

export interface SiteTemplate {
    id: string;
    name: string;
    config?: SiteBundle;
    updated_at: string;
}

export interface SiteBundle {
    schema_version: number;
    name: string;
    status: string;
    domains: string[];
    certificate_ids?: string[];
    origins: SiteOrigin[];
    [key: string]: unknown;
}

export interface BulkSiteResult {
    site_id: string;
    ok: boolean;
    error?: string;
}

export interface WAFResponse {
    type: 'DEFAULT' | 'HTML' | 'TEXT' | 'JSON';
    body?: string;
}

export interface WAFAction {
    type: 'MONITOR' | 'SHOW_PAGE' | 'BLOCK' | 'CAPTCHA' | 'REDIRECT' | 'ALLOW' | 'TAG';
    status_code?: number;
    response?: WAFResponse;
    redirect_url?: string;
    redirect_status?: number;
    tag?: string;
}

export interface WAFRule {
    id: string;
    name: string;
    enabled: boolean;
    type: 'MATCH' | 'RATE_LIMIT';
    conditions: WAFConditions;
    key?: string;
    key_name?: string;
    requests?: number;
    window_seconds?: number;
    burst?: number;
    backend?: 'LOCAL' | 'REDIS';
    failure_mode?: 'OPEN' | 'CLOSED' | 'LOCAL';
    action: WAFAction;
}

export interface WAFConditions {
    operator: 'AND' | 'OR';
    groups: WAFConditionGroup[];
}

export interface WAFConditionGroup {
    id: string;
    operator: 'AND' | 'OR';
    conditions: WAFCondition[];
}

export interface WAFCondition {
    id: string;
    field: string;
    field_name?: string;
    operator: string;
    value?: string;
    values?: string[];
    negate?: boolean;
    case_sensitive?: boolean;
}

export interface WAFRuleSet {
    id: string;
    name: string;
    enabled: boolean;
    rules: WAFRule[];
}

export interface SecurityPolicy {
    waf: {
        enabled: boolean;
        trusted_proxy_chain: boolean;
        trusted_proxies: string[];
        body_inspect_limit_bytes?: number;
        body_over_limit_action?: 'BLOCK' | 'PARTIAL';
        rule_sets: WAFRuleSet[];
    };
}

export interface SiteSecurityUpdateResponse extends SecurityPolicy {
    publish_job?: PublishJob;
    publish_error?: string;
}

export interface ClusterSecurityUpdateResponse extends SecurityPolicy {
    publish_error?: string;
}

export interface ClusterCachePolicy {
    response_headers?: {
        x_cache?: boolean;
        age?: boolean;
    };
    max_body_bytes?: number;
    methods?: string[];
    bypass_cache_control?: string[];
    surrogate_key_header?: string;
    rules: CacheRule[];
}

export interface ClusterCacheUpdateResponse extends ClusterCachePolicy {
    publish_error?: string;
}

export type WAFDSLScope = 'POLICY' | 'RULE_SET' | 'RULE' | 'GROUP';

export interface WAFDSLTarget {
    rule_set_id?: string;
    rule_id?: string;
    group_id?: string;
}

export interface WAFDSLRequest {
    scope: WAFDSLScope;
    target: WAFDSLTarget;
    waf: SecurityPolicy['waf'];
    source?: string;
}

export interface WAFDSLDiagnostic {
    severity: 'error' | 'warning';
    message: string;
    line: number;
    column: number;
    end_line: number;
    end_column: number;
}

export interface WAFDSLRenderResponse {
    source: string;
}

export interface WAFDSLValidationResponse {
    valid: boolean;
    source: string;
    policy?: SecurityPolicy['waf'];
    diagnostics: WAFDSLDiagnostic[];
}

export interface CreateSiteRequest {
    name: string;
    domains: string[];
    certificate_ids: string[];
    origins: SiteOrigin[];
}

export interface SiteListenerConfig {
    http_enabled?: boolean;
    http_port?: number;
    redirect_http_to_https?: boolean;
    https_enabled?: boolean;
    https_port?: number;
    http2_enabled?: boolean;
    http3_enabled?: boolean;
    tls_min_version?: string;
    hsts_enabled?: boolean;
    hsts_max_age?: number;
    hsts_include_subdomains?: boolean;
    hsts_preload?: boolean;
    ocsp_stapling_enabled?: boolean;
}

export type CacheKeyPart = 'METHOD' | 'SCHEME' | 'HOST' | 'PATH' | 'QUERY';

export interface CacheKeyConfig {
    parts?: CacheKeyPart[];
    headers?: string[];
    /** Omitted defaults to true server-side; only explicit false disables sorting. */
    query?: {
        normalize?: boolean;
        include?: string[];
        exclude?: string[];
    };
    /** Cookie names in the key. Avoid session cookies — one object per value. */
    cookies?: string[];
}

export interface CacheStaleConfig {
    enabled?: boolean;
    if_error_seconds?: number;
    while_revalidate_seconds?: number;
}

export interface CachePolicy {
    response_headers?: {
        x_cache?: boolean;
        age?: boolean;
    };
    dev_mode?: boolean;
    request_coalescing?: boolean;
    cache_range_requests?: boolean;
    max_body_bytes?: number;
    stale?: CacheStaleConfig;
    rules?: CacheRule[];
    methods?: string[];
    cache_key?: CacheKeyConfig;
    bypass_cache_control?: string[];
    surrogate_key_header?: string;
}

export interface CacheRule {
    name?: string;
    ttl?: {
        default_seconds?: number;
        status?: Record<string, number>;
        override_client_ttl?: boolean;
        client_seconds?: number;
    };
    conditions?: {
        group_operator?: string;
        groups?: Array<{
            operator?: string;
            rules?: Array<{
                type?: string;
                value?: string;
                values?: string[];
            }>;
        }>;
    };
    cache_key?: CacheKeyConfig;
    methods?: string[];
    bypass_cache_control?: string[];
    request_coalescing?: boolean;
    cache_range_requests?: boolean;
    stale?: CacheStaleConfig;
}

export interface CompressionPolicy {
    enabled?: boolean;
    extensions?: string[];
    excluded_extensions?: string[];
    mime_types?: string[];
    recompress?: boolean;
    minimum_length?: number;
    maximum_length?: number;
    excluded_paths?: string[];
}

export interface Certificate {
    id: string;
    name: string;
    source: 'MANUAL' | 'ACME';
    status:
        | 'PENDING'
        | 'ACTIVE'
        | 'DEPLOYING'
        | 'EXPIRING'
        | 'EXPIRED'
        | 'RENEWAL_FAILED'
        | 'DEPLOYMENT_FAILED'
        | 'REVOKING'
        | 'REVOKED'
        | 'REVOCATION_FAILED';
    fingerprint?: string;
    serial_number?: string;
    domains: string[];
    not_before?: string;
    expires_at?: string;
    issuer?: string;
    key_algorithm?: string;
    acme_directory_url?: string;
    acme_email?: string;
    acme_challenge_type?: 'HTTP_01' | 'DNS_01';
    auto_renew: boolean;
    renew_before_days: number;
    last_issued_at?: string;
    last_renewal_attempt_at?: string;
    last_renewal_error?: string;
    last_published_at?: string;
    last_publish_error?: string;
    revoked_at?: string;
    revocation_reason?: number;
    last_revocation_attempt_at?: string;
    last_revocation_error?: string;
    created_at: string;
    updated_at?: string;
}

export interface CreateCertificateRequest {
    name: string;
    certificate: string;
    private_key: string;
}

export interface CreateACMECertificateRequest {
    name: string;
    domains: string[];
    email: string;
    directory_url?: string;
    challenge_type: 'HTTP_01' | 'DNS_01';
    auto_renew: boolean;
    renew_before_days: number;
}

export interface CertificateJob {
    id: string;
    certificate_id: string;
    operation: 'ISSUE' | 'RENEW' | 'REISSUE' | 'REPUBLISH' | 'REVOKE';
    status: string;
    attempts: number;
    max_attempts: number;
    next_attempt_at: string;
    error?: string;
    created_at: string;
    updated_at: string;
}

export interface CreateACMECertificateResponse {
    certificate: Certificate;
    job: CertificateJob;
}

export interface PublishTask {
    id: string;
    site_id?: string;
    node_id?: string;
    status: string;
    created_at: string;
    updated_at?: string;
    error?: string;
}

export interface PublishStatus {
    state: string;
    has_active_tasks: boolean;
    has_failed_tasks: boolean;
    pending_count: number;
    running_count: number;
    failed_count: number;
    recent_tasks: PublishTask[];
}

export interface PublishJob {
    id: string;
    site_id: string;
    version?: number;
    status: string;
    attempts?: number;
    max_attempts?: number;
    next_attempt_at?: string;
    lease_owner?: string;
    lease_until?: string;
    heartbeat_at?: string;
    cancel_requested_at?: string;
    error?: string;
    created_at: string;
    updated_at?: string;
    enqueue_mode?:
        | 'CREATED'
        | 'PENDING_UPDATED'
        | 'RUNNING_REUSED'
        | 'CURRENT_REUSED'
        | 'IDEMPOTENT_REUSED';
}

export type ManagedJobKind =
    'PUBLISH' | 'PURGE' | 'INSTALL' | 'AGENT_UPGRADE' | 'DNS' | 'CERTIFICATE';

export interface ManagedJob {
    id: string;
    kind: ManagedJobKind;
    resource_id: string;
    resource_type: 'SITE' | 'NODE' | 'CLUSTER' | 'CERTIFICATE';
    resource_name: string;
    resource_hint?: string;
    operation: string;
    status: string;
    attempts: number;
    max_attempts: number;
    next_attempt_at: string;
    lease_owner?: string;
    lease_until?: string;
    heartbeat_at?: string;
    cancel_requested_at?: string;
    timeout_at?: string;
    result_json?: unknown;
    compensation_json?: unknown;
    input_json?: unknown;
    error?: string;
    created_at: string;
    updated_at: string;
    publish_context?: PublishContext;
}

export interface PublishContext {
    version: number;
    status: string;
    hash: string;
    created_at: string;
    baseline_version?: number;
    baseline_config?: unknown;
}

export interface JobMutationResponse {
    id: string;
    source_id: string;
    status: string;
    mode: 'cancel' | 'create' | 'current' | 'reset';
}

export interface ManagedJobPage {
    items: ManagedJob[];
    page: number;
    page_size: number;
    total: number;
}

export interface JobExecution {
    id: string;
    attempt: number;
    worker_id: string;
    status: string;
    started_at: string;
    heartbeat_at: string;
    finished_at?: string;
    result_json?: unknown;
    error?: string;
}

export type PurgeType = 'URL' | 'PREFIX' | 'TAG' | 'ALL';

export interface PurgeJob {
    id: string;
    site_id: string;
    type: PurgeType;
    value?: string;
    status: string;
    attempts?: number;
    max_attempts?: number;
    next_attempt_at?: string;
    lease_owner?: string;
    lease_until?: string;
    heartbeat_at?: string;
    cancel_requested_at?: string;
    error?: string;
    created_at: string;
    updated_at?: string;
}

export interface PrewarmResult {
    url: string;
    status_code?: number;
    success: boolean;
    error?: string;
}

export interface Summary {
    requests: number;
    ingress_bytes: number;
    egress_bytes: number;
    cache_hits: number;
    cache_misses: number;
    hit_rate: number;
}

export interface TopItem {
    value: string;
    requests: number;
    traffic_bytes: number;
}

export interface TrafficPoint {
    bucket: string;
    requests: number;
    ingress_bytes: number;
    egress_bytes: number;
    cache_egress_bytes: number;
}

export interface TrafficResponse {
    period: string;
    granularity: string;
    series: TrafficPoint[];
}

export interface DistributionItem {
    value: string;
    requests: number;
    ingress_bytes: number;
    egress_bytes: number;
}

export interface NodeRuntimePoint {
    bucket: string;
    node_id: string;
    cpu_usage_percent: number;
    memory_used_bytes: number;
    memory_total_bytes: number;
    load_1: number;
    load_5: number;
    load_15: number;
    connections: number;
    cache_used_bytes: number;
    cache_directory: string;
    cache_entries: number;
    cache_hits: number;
    cache_misses: number;
    cache_stale_hits: number;
    cache_evictions: number;
    cache_rejected_writes: number;
    cache_corruptions: number;
    cache_hit_rate: number;
    cache_capacity_ratio: number;
    cache_alerts: string[];
    disk_used_bytes: number;
    disk_total_bytes: number;
}

export interface NodeSnapshot extends NodeRuntimePoint {
    online: boolean;
    ingress_bytes_per_second: number;
    egress_bytes_per_second: number;
    cache_egress_bytes_per_second: number;
    requests_per_minute: number;
}

export interface NodeRuntimeResponse {
    period: string;
    series: NodeRuntimePoint[];
}

export interface AnalyticsParams {
    site_id?: string;
    node_id?: string;
    from?: string;
    to?: string;
}

export interface UsageTotal {
    requests: number;
    ingress_bytes: number;
    egress_bytes: number;
    cache_egress_bytes: number;
}

export interface MonitoringOverview {
    today: UsageTotal;
    yesterday: UsageTotal;
    month: UsageTotal;
    current_bandwidth_bps: number;
    today_peak_bandwidth_bps: number;
    month_peak_bandwidth_bps: number;
    today_unique_ips: number;
}
