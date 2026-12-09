// Typed same-origin API client. Cookie sessions only: credentials are
// included on every request and no token is ever persisted anywhere
// (no localStorage, no sessionStorage).
import type {
  AppNotification,
  AuditPage,
  CatalogItem,
  CloudAsset,
  CloudDocument,
  CloudDocumentPage,
  CloudDocumentSummary,
  IntegrationConnection,
  Inspection,
  KeyChallenge,
  LibraryDocument,
  LibraryDocumentSummary,
  Me,
  ModerationQueue,
  MyPublisher,
  OverlayPublicSummary,
  OverlayReviewItem,
  OverlayRevision,
  OverlayRevisionSummary,
  OverlaySummary,
  Overview,
  PackagePreflight,
  Paged,
  PlanView,
  PublisherKey,
  PublisherMember,
  PublisherRelease,
  PublisherReleasePage,
  PublisherTransfer,
  CreatedSignerApiKey,
  PackageSummary,
  RegistryGeneration,
  ReleaseReview,
  RemoteHost,
  SignerApiKey,
  StoredBackup,
  UploadReservation,
  PublisherReviewPage,
  LinkedProvider,
  StepUpAction,
  StepUpGrant,
  StepUpStart,
} from './types'

export class ApiError extends Error {
  status: number
  /** Machine-readable backend error code (`{error}` body), if any. */
  code?: string
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  })
  if (!response.ok) {
    let code: string | undefined
    try {
      const data = (await response.json()) as { error?: unknown; code?: unknown }
      if (typeof data.code === 'string') code = data.code
      else if (data && typeof data.error === 'string') code = data.error
    } catch {
      // Non-JSON failures carry no code.
    }
    throw new ApiError(response.status, `${init?.method ?? 'GET'} ${path} -> ${response.status}`, code)
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

/** Raw-body request (asset uploads): JSON in, JSON out, cookie session. */
async function requestRaw<T>(path: string, body: BodyInit, contentType: string): Promise<T> {
  const response = await fetch(path, {
    credentials: 'include',
    method: 'POST',
    headers: { 'Content-Type': contentType },
    body,
  })
  if (!response.ok) {
    let code: string | undefined
    try {
      const data = (await response.json()) as { code?: unknown; error?: unknown }
      if (typeof data.code === 'string') code = data.code
      else if (typeof data.error === 'string') code = data.error
    } catch {
      // Non-JSON failures carry no code.
    }
    throw new ApiError(response.status, `POST ${path} -> ${response.status}`, code)
  }
  return (await response.json()) as T
}

export const api = {
  me: () => request<Me>('/api/v1/me'),
  signOut: () =>
    request<unknown>('/api/auth/sign-out', { method: 'POST', body: JSON.stringify({}) }),
  signInEmail: (email: string, password: string) =>
    request<unknown>('/api/auth/sign-in/email', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  signInUsername: (username: string, password: string) =>
    request<unknown>('/api/auth/sign-in/username', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  setUsername: (username: string) =>
    request<unknown>('/api/auth/username/set', {
      method: 'POST',
      body: JSON.stringify({ username }),
    }),
  authProviders: () => request<{ google: boolean }>('/api/v1/auth/providers'),
  linkedProviders: () => request<LinkedProvider[]>('/api/v1/me/providers'),
  unlinkProvider: (providerId: string) =>
    request<unknown>('/api/v1/me/providers/unlink', {
      method: 'POST',
      body: JSON.stringify({ providerId }),
    }),
  overview: () => request<Overview>('/api/v1/admin/overview'),
  adminPublishers: (params: { status?: string; cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<PublisherReviewPage>(`/api/v1/admin/publishers${s ? `?${s}` : ''}`)
  },
  approvePublisher: (id: string) =>
    request<unknown>(`/api/v1/admin/publishers/${id}/approve`, { method: 'POST' }),
  temporaryApprovalAvailability: () => request<{ enabled: boolean }>('/api/v1/admin/temporary-log-approvals'),
  startTemporaryApproval: (publisherId: string, keyId: string | null) =>
    request<{ challengeId: string; expiresIn: number; fingerprint: string | null }>('/api/v1/admin/temporary-log-approvals', {
      method: 'POST', body: JSON.stringify({ publisherId, keyId }),
    }),
  confirmTemporaryApproval: (challengeId: string, code: string) =>
    request<void>(`/api/v1/admin/temporary-log-approvals/${encodeURIComponent(challengeId)}/confirm`, {
      method: 'POST', body: JSON.stringify({ code }),
    }),
  audit: (params: { cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<AuditPage>(`/api/v1/admin/audit${s ? `?${s}` : ''}`)
  },
  moderationQueue: (after?: string) =>
    request<ModerationQueue>(
      `/api/v1/moderation/releases${after ? `?after=${encodeURIComponent(after)}` : ''}`,
    ),
  documentReviewQueue: (after?: string) =>
    request<CloudDocumentPage<CloudDocument>>(
      `/api/v2/moderation/documents${after ? `?after=${encodeURIComponent(after)}` : ''}`,
      { cache: 'no-store' },
    ),
  publishedDocuments: (after?: string) =>
    request<CloudDocumentPage<CloudDocumentSummary>>(
      `/api/v2/catalog/documents${after ? `?after=${encodeURIComponent(after)}` : ''}`,
      { cache: 'no-store' },
    ),
  publishedDocumentVersion: (id: string, revision: number) =>
    request<CloudDocument>(`/api/v2/catalog/documents/${encodeURIComponent(id)}/versions/${revision}`, { cache: 'no-store' }),
  decideDocument: (id: string, revision: number, decision: 'approve' | 'reject', reason: string) =>
    request<void>(`/api/v2/moderation/documents/${encodeURIComponent(id)}/versions/${revision}/decision`, {
      method: 'POST', body: JSON.stringify({ decision, reason }),
    }),
  withdrawDocument: (id: string, revision: number, reason: string) =>
    request<void>(`/api/v2/moderation/documents/${encodeURIComponent(id)}/versions/${revision}/withdraw`, {
      method: 'POST', body: JSON.stringify({ reason }),
    }),
  inspectRelease: (id: string) =>
    request<Inspection>(`/api/v1/moderation/releases/${id}/inspection`, { method: 'POST' }),
  decideRelease: (id: string, decision: 'approve' | 'reject', reasonCode: string) =>
    request<unknown>(`/api/v1/moderation/releases/${id}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision, reasonCode }),
    }),
  yankRelease: (id: string, reason: string) =>
    request<unknown>(`/api/v1/moderation/releases/${id}/yank`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  recordAdvisory: (id: string, severity: string, message: string, url?: string) =>
    request<unknown>(`/api/v1/moderation/releases/${id}/advisory`, {
      method: 'POST',
      body: JSON.stringify({ severity, message, url: url || null }),
    }),
  myPublishers: () => request<MyPublisher[]>('/api/v1/publishers'),
  deletePublisher: (id: string) =>
    request<void>(`/api/v1/publishers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  createPublisher: (namespace: string) =>
    request<MyPublisher>('/api/v1/publishers', {
      method: 'POST',
      body: JSON.stringify({ namespace }),
    }),
  publisherMembers: (id: string) => request<PublisherMember[]>(`/api/v1/publishers/${id}/members`),
  setMemberRole: (id: string, userId: string, role: string) =>
    request<unknown>(`/api/v1/publishers/${id}/members/${encodeURIComponent(userId)}`, {
      method: 'PUT',
      body: JSON.stringify({ role }),
    }),
  removeMember: (id: string, userId: string) =>
    request<unknown>(`/api/v1/publishers/${id}/members/${encodeURIComponent(userId)}`, {
      method: 'DELETE',
    }),
  leavePublisher: (id: string) =>
    request<unknown>(`/api/v1/publishers/${id}/membership`, { method: 'DELETE' }),
  currentTransfer: (id: string) => request<PublisherTransfer>(`/api/v1/publishers/${id}/transfer`),
  offerTransfer: (id: string, recipientUserId: string) =>
    request<PublisherTransfer>(`/api/v1/publishers/${id}/transfer`, {
      method: 'POST',
      body: JSON.stringify({ recipientUserId }),
    }),
  cancelTransfer: (id: string) =>
    request<unknown>(`/api/v1/publishers/${id}/transfer`, { method: 'DELETE' }),
  acceptTransfer: (id: string, transferId: string) =>
    request<unknown>(`/api/v1/publishers/${id}/transfer/${transferId}/accept`, {
      method: 'POST',
    }),
  publisherKeys: (id: string) => request<PublisherKey[]>(`/api/v1/publishers/${id}/keys`),
  revokePublisherKey: (id: string, keyId: string) =>
    request<unknown>(`/api/v1/publishers/${id}/keys/${keyId}/revoke`, { method: 'POST' }),
  reserveUpload: (publisherId: string, size: number, sha256: string, idempotencyKey: string) =>
    request<UploadReservation>('/api/v1/plugins/uploads', {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify({ publisherId, size, sha256 }),
    }),
  completeUpload: (id: string) =>
    request<{ id: string; status: string }>(`/api/v1/plugins/uploads/${id}/complete`, {
      method: 'POST',
    }),
  submitRelease: (input: {
    uploadId: string
    publisherKeyId: string
    pluginId: string
    version: string
    target: string
  }) =>
    request<PublisherRelease>('/api/v1/plugins/releases', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  publisherReleases: (id: string, params: { cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<PublisherReleasePage>(`/api/v1/publishers/${id}/releases${s ? `?${s}` : ''}`)
  },
  releaseReview: (id: string) => request<ReleaseReview>(`/api/v1/plugins/releases/${id}/review`),
  stepUpPassword: (action: StepUpAction, publisherId: string, keyId: string | null, password: string) =>
    request<StepUpGrant>('/api/v1/step-up/password', {
      method: 'POST',
      body: JSON.stringify({ action, publisherId, keyId, password }),
    }),
  stepUpStart: (action: StepUpAction, publisherId: string, keyId: string | null, returnTo: string) =>
    request<StepUpStart>('/api/v1/step-up/oauth/start', {
      method: 'POST',
      body: JSON.stringify({ action, publisherId, keyId, returnTo }),
    }),
  publisherKeyChallenge: (publisherId: string, grantId: string) =>
    request<KeyChallenge>(`/api/v1/publishers/${publisherId}/keys/challenges`, {
      method: 'POST',
      body: JSON.stringify({ stepUpGrant: grantId }),
    }),
  requestPublisherKey: (
    publisherId: string,
    proof: { challengeId: string; keyId: string; publicKey: string; signature: string },
    grantId: string,
  ) =>
    request<PublisherKey>(`/api/v1/publishers/${publisherId}/keys`, {
      method: 'POST',
      body: JSON.stringify({ ...proof, stepUpGrant: grantId }),
    }),
  adminPublisherKeys: (publisherId: string) =>
    request<PublisherKey[]>(`/api/v1/admin/publishers/${publisherId}/keys`),
  approvePublisherKey: (publisherId: string, keyId: string, grantId: string) =>
    request<unknown>(`/api/v1/admin/publishers/${publisherId}/keys/${keyId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ stepUpGrant: grantId }),
    }),
  // ---- Account: plan, export, backups, deletion ----
  myPlan: () => request<PlanView>('/api/v1/me/plan'),
  setAccountPlan: (userId: string, plan: string) =>
    request<void>('/api/v1/admin/account-plan', { method: 'POST', body: JSON.stringify({ userId, plan }) }),
  accountExport: () => request<unknown>('/api/v2/me/export'),
  deletionBlockers: () => request<unknown>('/api/v1/me/deletion-blockers'),
  deleteAccount: (password: string) =>
    request<void>('/api/v1/me', { method: 'DELETE', body: JSON.stringify({ password }) }),
  backups: () => request<{ items: StoredBackup[] }>('/api/v2/me/backups'),
  createBackup: (name: string) =>
    request<StoredBackup>('/api/v2/me/backups', { method: 'POST', body: JSON.stringify({ name }) }),
  backupManifest: (id: string) => request<unknown>(`/api/v2/me/backups/${encodeURIComponent(id)}`),
  deleteBackup: (id: string) => request<void>(`/api/v2/me/backups/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  restoreBackup: (id: string, mode: 'replace' | 'merge', dryRun: boolean) =>
    request<unknown>(`/api/v2/me/backups/${encodeURIComponent(id)}/restore`, {
      method: 'POST',
      body: JSON.stringify({ mode, dryRun }),
    }),
  // ---- Catalog (v3, anonymous) + fork ----
  catalogItems: (params: { q?: string; kind?: string; cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.kind) q.set('kind', params.kind)
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<{ items: CatalogItem[]; nextCursor: string | null; dataState?: string }>(`/api/v3/catalog/items${s ? `?${s}` : ''}`)
  },
  forkDocument: (id: string, revision?: number) =>
    request<unknown>(`/api/v2/catalog/documents/${encodeURIComponent(id)}/fork`, {
      method: 'POST',
      body: JSON.stringify(revision ? { revision } : {}),
    }),
  // ---- My library (v2 templates/profiles) ----
  libraryDocuments: (params: { kind?: string; q?: string; after?: string }) => {
    const qs = new URLSearchParams()
    if (params.kind) qs.set('kind', params.kind)
    if (params.q) qs.set('q', params.q)
    if (params.after) qs.set('after', params.after)
    const s = qs.toString()
    return request<Paged<LibraryDocumentSummary>>(`/api/v2/library/documents${s ? `?${s}` : ''}`)
  },
  libraryDocument: (id: string) => request<LibraryDocument>(`/api/v2/library/documents/${encodeURIComponent(id)}`),
  libraryVersions: (id: string, after?: number) =>
    request<Paged<LibraryDocumentSummary>>(
      `/api/v2/library/documents/${encodeURIComponent(id)}/versions${after ? `?after=${after}` : ''}`,
    ),
  libraryVersion: (id: string, revision: number) =>
    request<LibraryDocument>(`/api/v2/library/documents/${encodeURIComponent(id)}/versions/${revision}`),
  submitLibraryVersion: (id: string, revision: number) =>
    request<void>(`/api/v2/library/documents/${encodeURIComponent(id)}/versions/${revision}/submit`, { method: 'POST' }),
  withdrawLibraryVersion: (id: string, revision: number, reason: string) =>
    request<void>(`/api/v2/library/documents/${encodeURIComponent(id)}/versions/${revision}/withdraw`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  deleteLibraryDocument: (id: string, revision: number) =>
    request<void>(`/api/v2/library/documents/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'If-Match': `"${revision}"` },
    }),
  // ---- Assets (v3) ----
  assets: (params: { cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<Paged<CloudAsset>>(`/api/v3/assets${s ? `?${s}` : ''}`)
  },
  uploadAsset: (bytes: Uint8Array, mime: string) => requestRaw<CloudAsset>('/api/v3/assets', bytes as BodyInit, mime),
  setAssetLabel: (id: string, label: string | null) =>
    request<CloudAsset>(`/api/v3/assets/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ label }),
    }),
  deleteAsset: (id: string) => request<void>(`/api/v3/assets/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  // ---- Overlays (v3 backups; source only, never executed here) ----
  overlays: (params: { cursor?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<Paged<OverlaySummary>>(`/api/v3/overlays${s ? `?${s}` : ''}`)
  },
  overlayRevisions: (id: string, params: { cursor?: string; limit?: number } = {}) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<{ id: string; currentRevision: number } & Paged<OverlayRevisionSummary>>(
      `/api/v3/overlays/${encodeURIComponent(id)}/revisions${s ? `?${s}` : ''}`,
    )
  },
  overlayRevision: (id: string, revision: number) =>
    request<OverlayRevision>(`/api/v3/overlays/${encodeURIComponent(id)}/revisions/${revision}`),
  deleteOverlay: (id: string) => request<void>(`/api/v3/overlays/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  submitOverlayReview: (id: string, revision: number) =>
    request<unknown>(`/api/v3/overlays/${encodeURIComponent(id)}/revisions/${revision}/submit`, { method: 'POST' }),
  withdrawOverlay: (id: string, revision: number, reason: string) =>
    request<unknown>(`/api/v3/overlays/${encodeURIComponent(id)}/revisions/${revision}/withdraw`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  overlayReviewQueue: (after?: string) =>
    request<Paged<OverlayReviewItem>>(`/api/v3/moderation/overlays${after ? `?after=${encodeURIComponent(after)}` : ''}`),
  decideOverlay: (id: string, revision: number, decision: 'approve' | 'reject', reason: string) =>
    request<void>(`/api/v3/moderation/overlays/${encodeURIComponent(id)}/versions/${revision}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision, reason }),
    }),
  moderateWithdrawOverlay: (id: string, revision: number, reason: string) =>
    request<void>(`/api/v3/moderation/overlays/${encodeURIComponent(id)}/versions/${revision}/withdraw`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  publicOverlays: (after?: string) =>
    request<Paged<OverlayPublicSummary>>(`/api/v3/catalog/overlays${after ? `?after=${encodeURIComponent(after)}` : ''}`),
  forkOverlay: (id: string) =>
    request<unknown>(`/api/v3/catalog/overlays/${encodeURIComponent(id)}/fork`, { method: 'POST' }),
  // ---- Packages (v3; create/read/preflight/delete by id — no list route) ----
  createPackage: (title: string, items: unknown[]) =>
    request<{ id: string; revision: number; status: string }>('/api/v3/packages', {
      method: 'POST',
      body: JSON.stringify({ title, items }),
    }),
  packagePreflight: (id: string) => request<PackagePreflight>(`/api/v3/packages/${encodeURIComponent(id)}/preflight`),
  deletePackage: (id: string) => request<void>(`/api/v3/packages/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  // ---- Remote control (v3) ----
  remoteHosts: () => request<{ items: RemoteHost[] }>('/api/v3/remote/hosts'),
  remoteDevices: () => request<{ items: Record<string, unknown>[] }>('/api/v3/remote/devices'),
  revokeRemoteDevice: (deviceId: string) =>
    request<void>(`/api/v3/remote/devices/${encodeURIComponent(deviceId)}`, { method: 'DELETE' }),
  remoteGrants: (hostId: string) => request<{ items: Record<string, unknown>[] }>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/grants`),
  revokeRemoteGrant: (hostId: string, grantId: string) =>
    request<void>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/grants/${encodeURIComponent(grantId)}/revoke`, { method: 'POST' }),
  remoteSessions: (hostId: string) => request<{ items: Record<string, unknown>[] }>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/sessions`),
  revokeRemoteSession: (hostId: string, sessionId: string) =>
    request<void>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/sessions/${encodeURIComponent(sessionId)}/revoke`, { method: 'POST' }),
  remoteInvitations: (hostId: string) => request<{ items: Record<string, unknown>[] }>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/invitations`),
  revokeRemoteInvitation: (hostId: string, invitationId: string) =>
    request<void>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/invitations/${encodeURIComponent(invitationId)}/revoke`, { method: 'POST' }),
  // ---- Integrations (v3 webhook) ----
  integrationProviders: () => request<{ providers: { id: string; deliveryPath: string }[] }>('/api/v3/integrations/providers'),
  integrationConnections: () => request<{ items: IntegrationConnection[] }>('/api/v3/integrations/connections'),
  connectIntegration: (providerId: string, label: string) =>
    request<{ connectionId: string; secret: string; deliveryPath: string }>(`/api/v3/integrations/${encodeURIComponent(providerId)}/connect`, {
      method: 'POST',
      body: JSON.stringify({ label }),
    }),
  integrationEvents: (connectionId: string) =>
    request<{ items: { deliveryId: string; receivedAt: string; payload: unknown }[] }>(`/api/v3/integrations/connections/${encodeURIComponent(connectionId)}/events`),
  revokeIntegration: (connectionId: string) =>
    request<void>(`/api/v3/integrations/connections/${encodeURIComponent(connectionId)}`, { method: 'DELETE' }),
  // ---- Registry (admin) + in-backend signer ----
  registryGenerations: () =>
    request<{ contractVersion: number; currentGeneration: number | null; items: RegistryGeneration[] }>('/api/v1/admin/registry/generations'),
  notifications: (limit = 50) => request<{ items: AppNotification[]; unread: number }>(`/api/v1/me/notifications?limit=${limit}`),
  markNotificationRead: (id: string) =>
    request<void>(`/api/v1/me/notifications/${encodeURIComponent(id)}/read`, { method: 'POST' }),
  markAllNotificationsRead: () => request<{ updated: number }>('/api/v1/me/notifications/read-all', { method: 'POST' }),
  pruneOverlay: (id: string, keepRevisions: number) =>
    request<{ id: string; deletedRevisions: number }>(`/api/v3/overlays/${encodeURIComponent(id)}/prune`, {
      method: 'POST',
      body: JSON.stringify({ keepRevisions }),
    }),
  createLibraryDocument: (kind: 'template' | 'profile', document: unknown) =>
    request<LibraryDocument>('/api/v2/library/documents', { method: 'POST', body: JSON.stringify({ kind, document }) }),
  updateLibraryDocument: (id: string, revision: number, document: unknown) =>
    request<LibraryDocument>(`/api/v2/library/documents/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'If-Match': `"${revision}"` },
      body: JSON.stringify({ document }),
    }),
  createRemoteHost: (name: string) =>
    request<RemoteHost>('/api/v3/remote/hosts', { method: 'POST', body: JSON.stringify({ name, protocolVersion: 1 }) }),
  createRemoteInvitation: (hostId: string, requestedRole: string) =>
    request<{ id: string; token: string }>(`/api/v3/remote/hosts/${encodeURIComponent(hostId)}/invitations`, {
      method: 'POST',
      body: JSON.stringify({ requestedRole }),
    }),
  signerApiKeys: () => request<{ items: SignerApiKey[] }>('/api/v3/signer/api-keys'),
  createSignerApiKey: (label: string) =>
    request<CreatedSignerApiKey>('/api/v3/signer/api-keys', { method: 'POST', body: JSON.stringify({ label }) }),
  revokeSignerApiKey: (id: string) =>
    request<void>(`/api/v3/signer/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  packagesList: (params: { cursor?: string; limit?: number } = {}) => {
    const q = new URLSearchParams()
    if (params.cursor) q.set('cursor', params.cursor)
    if (params.limit) q.set('limit', String(params.limit))
    const s = q.toString()
    return request<Paged<PackageSummary>>(`/api/v3/packages${s ? `?${s}` : ''}`)
  },
}
