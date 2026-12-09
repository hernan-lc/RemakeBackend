// Shared DTOs for the Cloud API. Field names mirror the backend's
// camelCase serialization; ADMIN_READ_CONTRACT_VERSION must match the
// backend's `admin::ADMIN_READ_CONTRACT_VERSION`.
export const ADMIN_READ_CONTRACT_VERSION = 1

export interface Me {
  id: string
  email: string
  name: string
  roles: string[]
}

export interface LinkedProvider {
  providerId: string
  accountId: string
}

export interface Overview {
  contractVersion: number
  publishers: { pending: number; approved: number; suspended: number }
  releases: {
    awaitingVerification: number
    integrityPassed: number
    antivirusPassed: number
    reviewApproved: number
    reviewRejected: number
    rejected: number
  }
  pendingKeys: number
  auditEvents: number
}

export interface PublisherReviewItem {
  id: string
  namespace: string
  status: string
  createdAt: string
}

export interface PublisherReviewPage {
  contractVersion: number
  items: PublisherReviewItem[]
  nextCursor: string | null
}

export interface AuditEventView {
  id: string
  action: string
  actorUserId: string
  targetUserId: string | null
  publisherId: string | null
  subjectId: string | null
  oldRole: string | null
  newRole: string | null
  createdAt: string
}

export interface AuditPage {
  contractVersion: number
  events: AuditEventView[]
  nextCursor: string | null
}

export interface ModerationCandidate {
  id: string
  publisherId: string
  namespace: string
  pluginId: string
  version: string
  target: string
  sha256: string
  size: number
  keyId: string
  keyFingerprint: string
  yanked: boolean
  yankReason: string | null
  advisory: { severity: string; message: string; url: string | null } | null
}

export interface ModerationQueue {
  items: ModerationCandidate[]
  nextCursor: string | null
}

export interface CloudDocumentSummary {
  id: string
  kind: 'template' | 'profile'
  slug: string
  revision: number
  title: string
  sha256: string
  status: 'pending' | 'published'
}

export interface CloudDocument extends CloudDocumentSummary {
  document: unknown
}

export interface CloudDocumentPage<T extends CloudDocumentSummary> {
  items: T[]
  nextCursor: string | null
}

export interface Inspection {
  url: string
  expiresIn: number
}

export interface PlanLimits {
  maxRecords: number
  maxBytes: number
  maxChanges: number
  maxChangeBytes: number
  maxAssets: number
  maxAssetsBytes: number
  maxOverlays: number
  maxRevisionsPerOverlay: number
  maxOverlayBytes: number
  maxBackups: number
  maxBackupBytes: number
}

export interface PlanUsage {
  records: number
  recordBytes: number
  assets: number
  assetBytes: number
  overlays: number
  overlayBytes: number
  backups: number
  backupBytes: number
}

export interface PlanView {
  plan: string
  limits: PlanLimits
  usage: PlanUsage
}

/** One stored-backup metadata row (`GET /api/v2/me/backups`). */
export interface StoredBackup {
  id: string
  name: string
  createdAt: string
  sizeBytes: number
  workspaceSync: number
  library: number
  mediaLibrary: number
  assets: number
}

/** Private template/profile library summary (v2). */
export interface LibraryDocumentSummary {
  id: string
  kind: 'template' | 'profile'
  slug: string
  revision: number
  title: string
  sha256: string
  status: string
  forkOf?: { documentId: string; revision: number } | null
}

export interface LibraryDocument extends LibraryDocumentSummary {
  document: unknown
}

export interface Paged<T> {
  items: T[]
  nextCursor: string | null
}

/** v3 presentation-catalog item. Fields beyond identity/presentation are
 * projected defensively in the view; the signed package stays authoritative. */
export interface CatalogItem {
  identity: { kind: string; id: string }
  presentation?: { title?: string; summary?: string; publisher?: string | null }
  [key: string]: unknown
}

export interface CloudAsset {
  id: string
  sha256: string
  mime: string
  width: number
  height: number
  size: number
  createdAt: string
  label?: string
}

/** Overlay backup summary. `hasScript` labels a `<script setup>` backup:
 * shown as a badge, its source is never executed by this dashboard. */
export interface OverlaySummary {
  id: string
  kind: string
  name: string
  revision: number
  status: string
  createdAt: string
  updatedAt?: string
  hasScript: boolean
  elementCount: number
}

export interface OverlayRevisionSummary {
  revision: number
  status: string
  name: string
  sha256: string
  createdAt: string
  current: boolean
}

export interface OverlayRevision extends OverlayRevisionSummary {
  id: string
  schemaVersion: number
  hasScript: boolean
  document: unknown
}

export interface OverlayPublicSummary {
  id: string
  title: string
  kind: string
  revision: number
  status: string
  sha256: string
  createdAt: string
  hasScript: boolean
}

export interface OverlayReviewItem {
  id: string
  owner: string
  title: string
  revision: number
  sha256: string
  createdAt: string
  hasScript: boolean
  document: unknown
}

export interface AppNotification {
  id: string
  kind: string
  title: string
  body: string
  subjectId: string | null
  isRead: boolean
  createdAt: string
}

export interface PackagePreflightItem {
  kind: string
  id: string
  version: string | null
  revision: number | null
  required: boolean
  status: string
  hasScript?: boolean
  permissions: string
  activation?: string
}

export interface PackagePreflight {
  packageVersion: number
  items: PackagePreflightItem[]
  blocking: unknown[]
  canApply: boolean
  requiresScriptReview?: boolean
  applyMode: string
}

export interface RemoteHost {
  id: string
  name: string
  status: string
  protocolVersion: number
  revision: number
  online: boolean
  [key: string]: unknown
}

export interface IntegrationConnection {
  id: string
  provider: string
  label: string
  status: string
  createdAt: string
}

export interface RegistryGeneration {
  id: string
  generation: number
  candidateId: string
  inventorySha256: string
  manifestSha256: string | null
  rootFingerprint: string
  indexKeyId: string
  releaseCount: number
  fileCount: number
  status: string
  createdAt: string
  activatedAt: string | null
  activatedBy: string | null
  supersededBy: number | null
}

/** Per-user signer API key metadata (the plaintext is shown once, at creation). */
export interface SignerApiKey {
  id: string
  label: string
  prefix: string
  createdAt: string
  lastUsedAt: string | null
}

export interface CreatedSignerApiKey extends SignerApiKey {
  key: string
}

export interface PackageSummary {
  id: string
  title: string
  revision: number
  createdAt: string
  itemCount: number
}

export interface MyPublisher {
  id: string
  namespace: string
  status: string
  role: string
}

export type StepUpAction = 'publisher.key.enroll' | 'publisher.key.approve'

export interface StepUpGrant {
  grantId: string
  expiresIn: number
}

export interface StepUpStart {
  authorizationUrl: string
  expiresIn: number
}

export interface KeyChallenge {
  challengeId: string
  nonce: string
  expiresIn: number
}

export interface PublisherKey {
  id: string
  keyId: string
  publicKey: string
  fingerprint: string
  status: string
}

// NOTE: the members endpoint serializes snake_case (no camelCase rename on
// the backend struct); mirror it exactly rather than transforming.
export interface PublisherMember {
  user_id: string
  role: string
}

export interface PublisherTransfer {
  id: string
  offeredBy: string
  recipientUserId: string
}

export interface ReleaseAdvisory {
  severity: string
  message: string
  url: string | null
}

export interface ReleaseModeration {
  decision: string
  reasonCode: string
}

export interface ReleaseVerification {
  status: string
  resultClass: string | null
}

export interface PublisherRelease {
  id: string
  publisherId: string
  uploadId: string
  publisherKeyId: string
  pluginId: string
  version: string
  target: string
  status: string
  sha256: string
  size: number
  keyId: string
  keyFingerprint: string
  yanked: boolean
  yankReason: string | null
  advisory: ReleaseAdvisory | null
  moderation: ReleaseModeration | null
  verification: ReleaseVerification | null
}

export interface PublisherReleasePage {
  items: PublisherRelease[]
  nextCursor: string | null
}

export interface UploadReservation {
  id: string
  url: string
  headers: Record<string, string>
  expiresIn: number
}

export interface ReleaseReview {
  decision: string
  reasonCode: string
  yanked: boolean
  yankReason: string | null
  advisory: ReleaseAdvisory | null
}

export type PublisherRole = 'owner' | 'admin' | 'publisher' | 'viewer'

export function canPublish(role: string): boolean {
  return role === 'owner' || role === 'admin' || role === 'publisher'
}

export function canManageMembers(role: string): boolean {
  return role === 'owner'
}

export function canManageKeys(role: string): boolean {
  return role === 'owner' || role === 'admin'
}

export function isCloudAdmin(me: Me | null | undefined): boolean {
  return me?.roles.includes('admin') ?? false
}

export function isReviewer(me: Me | null | undefined): boolean {
  return me?.roles.some((r) => r === 'admin' || r === 'moderator') ?? false
}
