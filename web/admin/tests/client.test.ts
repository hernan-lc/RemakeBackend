import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, api } from '../src/api/client'

function mockFetchOnce(body: unknown, status = 200) {
  const fetch = vi.fn().mockResolvedValue(
    new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    }),
  )
  vi.stubGlobal('fetch', fetch)
  return fetch
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('typed API client', () => {
  it('sends cookie sessions, never tokens', async () => {
    const fetch = mockFetchOnce({ id: 'u', email: 'a@b.c', name: 'n', roles: ['admin'] })
    await api.me()
    const [url, init] = fetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/me')
    expect(init.credentials).toBe('include')
    expect(JSON.stringify(init.headers)).not.toMatch(/bearer|token|authoriz/i)
  })

  it('maps HTTP failures to statuses for 401/403 handling', async () => {
    mockFetchOnce({ error: 'x' }, 401)
    await expect(api.overview()).rejects.toMatchObject({ status: 401 })
    mockFetchOnce({ error: 'x' }, 403)
    await expect(api.audit({})).rejects.toMatchObject({ status: 403 })
  })

  it('builds admin list query strings', async () => {
    const fetch = mockFetchOnce({ contractVersion: 1, items: [], nextCursor: null })
    await api.adminPublishers({ status: 'pending', cursor: 'abc', limit: 50 })
    expect(fetch.mock.calls[0]![0]).toBe('/api/v1/admin/publishers?status=pending&cursor=abc&limit=50')
  })

  it('routes username and email sign-in to their endpoints', async () => {
    let fetch = mockFetchOnce({})
    await api.signInUsername('admin', 'pw')
    expect(fetch.mock.calls[0]![0]).toBe('/api/auth/sign-in/username')
    expect(fetch.mock.calls[0]![1]).toMatchObject({ method: 'POST' })
    expect(String(fetch.mock.calls[0]![1]?.body)).toContain('"username":"admin"')
    fetch = mockFetchOnce({})
    await api.signInEmail('a@b.c', 'pw')
    expect(fetch.mock.calls[0]![0]).toBe('/api/auth/sign-in/email')
  })

  it('reads providers and manages links without tokens', async () => {
    let fetch = mockFetchOnce({ google: true })
    await expect(api.authProviders()).resolves.toEqual({ google: true })
    expect(fetch.mock.calls[0]![0]).toBe('/api/v1/auth/providers')
    fetch = mockFetchOnce([{ providerId: 'credential', accountId: 'a' }])
    await expect(api.linkedProviders()).resolves.toEqual([{ providerId: 'credential', accountId: 'a' }])
    fetch = mockFetchOnce(undefined, 204)
    await api.unlinkProvider('google')
    expect(fetch.mock.calls[0]![0]).toBe('/api/v1/me/providers/unlink')
    expect(String(fetch.mock.calls[0]![1]?.body)).toContain('"providerId":"google"')
  })

  it('maps v3 error envelopes by their code field', async () => {
    mockFetchOnce({ code: 'misconfigured', requestId: 'r1', messageKey: 'api.misconfigured', retryable: false }, 503)
    await expect(api.assets({})).rejects.toMatchObject({ status: 503, code: 'misconfigured' })
  })

  it('routes the v2/v3 workspace sections to their endpoints', async () => {
    let fetch = mockFetchOnce({ plan: 'free', limits: {}, usage: {} })
    await api.myPlan()
    expect(fetch.mock.calls[0]![0]).toBe('/api/v1/me/plan')

    fetch = mockFetchOnce({ items: [], nextCursor: null })
    await api.catalogItems({ q: 'gift', kind: 'template', limit: 50 })
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/catalog/items?q=gift&kind=template&limit=50')

    fetch = mockFetchOnce({ items: [], nextCursor: null })
    await api.assets({ limit: 50 })
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/assets?limit=50')

    fetch = mockFetchOnce({ id: 'a1' })
    await api.uploadAsset(new Uint8Array([137, 80, 78, 71]), 'image/png')
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/assets')
    expect(fetch.mock.calls[0]![1]).toMatchObject({ method: 'POST', credentials: 'include' })

    fetch = mockFetchOnce({ items: [] })
    await api.remoteHosts()
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/remote/hosts')

    fetch = mockFetchOnce({ items: [] })
    await api.signerApiKeys()
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/signer/api-keys')
    fetch = mockFetchOnce({ id: 'k1', label: 'laptop', prefix: 'ttk_abcd', key: 'ttk_secret', createdAt: '2026-01-01T00:00:00Z', lastUsedAt: null })
    await api.createSignerApiKey('laptop')
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/signer/api-keys')
    expect(fetch.mock.calls[0]![1]).toMatchObject({ method: 'POST' })
    fetch = mockFetchOnce({ items: [], nextCursor: null })
    await api.packagesList({ limit: 50 })
    expect(fetch.mock.calls[0]![0]).toBe('/api/v3/packages?limit=50')

    fetch = mockFetchOnce({ contractVersion: 1, currentGeneration: null, items: [] })
    await api.registryGenerations()
    expect(fetch.mock.calls[0]![0]).toBe('/api/v1/admin/registry/generations')
  })

  it('never persists anything to web storage', async () => {
    // jsdom provides storage; the assertion is that the client never uses
    // it. Any token-in-storage regression trips these spies.
    const sets: string[][] = []
    const spy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation((k: string, v: string) => {
      sets.push([k, v])
    })
    mockFetchOnce({ id: 'u', email: 'a@b.c', name: 'n', roles: [] })
    await api.me()
    mockFetchOnce(undefined, 204)
    await api.signOut()
    expect(sets).toEqual([])
    spy.mockRestore()
    expect(ApiError).toBeDefined()
  })
})
