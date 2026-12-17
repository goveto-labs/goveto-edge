import { describe, expect, it } from 'vitest';

import { ApiError } from './client.ts';
import { dnsErrorMessage } from './dns.ts';

describe('DNS provider errors', () => {
    function display(body: unknown) {
        return dnsErrorMessage(
            new ApiError(
                'Request failed with status code 502',
                502,
                body,
                'bad_gateway',
                'api-123'
            ),
            'Failed to load provider zones'
        );
    }

    it.each([
        { code: 'bad_gateway', msg: 'DescribeDomains Forbidden (Aliyun request ID: cloud-123)' },
        { error: { message: 'DescribeDomains Forbidden (Aliyun request ID: cloud-123)' } },
        'DescribeDomains Forbidden (Aliyun request ID: cloud-123)',
    ])('shows the provider reason and both request IDs', (body) => {
        expect(display(body)).toBe(
            'DescribeDomains Forbidden (Aliyun request ID: cloud-123) (HTTP 502, request ID: api-123)'
        );
    });

    it.each(['', undefined, '<html>gateway</html>', 'GET /?Signature=hidden'])(
        'provides log guidance without echoing a gateway page or signed URL',
        (body) => {
            expect(display(body)).toBe(
                'Failed to load provider zones. No error details returned. Check the control API and reverse proxy logs. (HTTP 502, request ID: api-123)'
            );
        }
    );
});
