import { afterEach, expect, test, vi } from 'vitest';

import { getConsoleVersion } from './version.ts';

afterEach(() => vi.unstubAllGlobals());

test('the public version check cannot send or overwrite login cookies', async () => {
    const fetch = vi
        .fn()
        .mockResolvedValue(Response.json({ code: 'ok', data: { version: '1.2.3' } }));
    vi.stubGlobal('fetch', fetch);

    expect(await getConsoleVersion()).toBe('1.2.3');
    expect(fetch).toHaveBeenCalledWith(
        '/health/live',
        expect.objectContaining({ credentials: 'omit' })
    );
});
