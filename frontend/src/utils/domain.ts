export function normalizeDomain(value: string) {
    return value.trim().toLowerCase().replace(/\.$/, '');
}

export function validateDomain(value: string, allowWildcard: boolean) {
    if (!value) return 'Enter a domain.';
    if (value.includes('://') || /[/:,\s]/.test(value)) {
        return `Enter a hostname without a protocol, port, or path: ${value}`;
    }
    const wildcard = value.startsWith('*.');
    if (wildcard && !allowWildcard) {
        return `Wildcard domains are not allowed: ${value}`;
    }
    const hostname = wildcard ? value.slice(2) : value;
    if (!hostname.includes('.') || hostname.startsWith('.') || hostname.endsWith('.')) {
        return `Enter a valid hostname: ${value}`;
    }
    if (hostname.includes('*')) {
        return `Only a leading *. wildcard label is supported: ${value}`;
    }
    return '';
}
