//! Persistence boundaries for Cloud bounded contexts.
//!
//! HTTP handlers depend on these repository traits rather than on a concrete
//! database pool. Implementations own transactions, backend-specific locking,
//! and SQL dialect details so a second backend can be introduced without
//! changing API contracts.

pub mod account;
pub mod admin;
pub mod assets;
pub mod auth_users;
pub mod backups;
pub mod catalog;
pub mod catalog_pages;
pub mod catalog_v3;
pub mod integration_entities;
pub mod integrations;
pub mod legacy_sync;
pub mod library;
pub mod library_digest;
pub mod local_backup;
pub mod moderation;
pub mod notifications;
pub mod overlay_entities;
pub mod overlays;
pub mod packages;
pub mod plan_entities;
pub mod plans;
pub mod publisher_entities;
pub mod publisher_keys;
pub mod publishers;
pub mod readiness;
pub mod registry;
pub mod releases;
pub mod remote;
pub mod remote_access;
pub mod remote_cluster;
pub mod remote_hosts;
pub mod remote_relay;
pub mod remote_rtc;
pub mod remote_tunnel;
pub mod signer_keys;
pub mod snapshot_publish;
pub mod snapshots;
pub mod sqlite_account;
pub mod sqlite_admin;
pub mod sqlite_assets;
pub mod sqlite_auth_users;
pub mod sqlite_backups;
pub mod sqlite_catalog;
pub mod sqlite_catalog_pages;
pub mod sqlite_catalog_v3;
pub mod sqlite_driver;
pub mod sqlite_integrations;
pub mod sqlite_legacy_sync;
pub mod sqlite_library;
pub mod sqlite_local;
pub mod sqlite_moderation;
pub mod sqlite_notifications;
pub mod sqlite_overlays;
pub mod sqlite_packages;
pub mod sqlite_plans;
pub mod sqlite_publication_schema;
pub mod sqlite_publisher_keys;
pub mod sqlite_publishers;
pub mod sqlite_registry;
pub mod sqlite_releases;
pub mod sqlite_remote;
pub mod sqlite_remote_access;
pub mod sqlite_remote_cluster;
pub mod sqlite_remote_hosts;
pub mod sqlite_remote_relay;
pub mod sqlite_remote_rtc;
pub mod sqlite_remote_schema;
pub mod sqlite_remote_tunnel;
pub mod sqlite_signer_keys;
pub mod sqlite_snapshot_publish;
pub mod sqlite_snapshot_schema;
pub mod sqlite_snapshots;
pub mod sqlite_step_up;
pub mod sqlite_temporary_log_approval;
pub mod sqlite_uploads;
pub mod sqlite_workers;
pub mod sqlite_workspace;
pub mod step_up;
pub mod temporary_log_approval;
#[cfg(feature = "turso")]
pub mod turso_plans;
pub mod uploads;
pub mod workers;
pub mod workspace;

pub use admin::{
    AdminAuditEventRecord, AdminAuditPageRecord, AdminOverviewRecord, AdminPublisherPageRecord,
    AdminPublisherRecord, AdminRepository, AdminStoreError, SqlxAdminRepository,
};
pub use assets::{
    AssetContentRecord, AssetRecord, AssetRepository, AssetStoreError, AssetUploadOutcome,
    SqlxAssetRepository,
};
pub use auth_users::{load_user_row, user_id_for_email, AuthUserRow, AuthUserStoreError};

pub use catalog::{
    CatalogRepository, CatalogStoreError, CatalogVersionRecord, PluginCatalogPageRecord,
    SqlxCatalogRepository,
};
pub use integrations::{
    DeliveryRecordOutcome, IntegrationConnectionRecord, IntegrationEventRecord,
    IntegrationRepository, IntegrationRevokeOutcome, IntegrationStoreError,
    SqlxIntegrationRepository,
};
pub use library::{
    LibraryDocumentRecord, LibraryPage, LibraryRepository, LibraryStoreError, LibraryWriteResult,
    SqlxLibraryRepository,
};
pub use moderation::{
    InspectionMetadataRecord, ModerationAdvisoryRecord, ModerationCandidateRecord,
    ModerationQueueRecord, ModerationRepository, ModerationStoreError, PublicationRequestRecord,
    SqlxModerationRepository,
};
pub use overlays::{
    OverlayPublishedRecord, OverlayRecord, OverlayRepository, OverlayReviewRecord,
    OverlayRevisionMeta, OverlayRevisionPage, OverlayRevisionRecord, OverlayStoreError,
    OverlaySummaryRecord, SqlxOverlayRepository,
};
pub use packages::{
    PackageItemStatus, PackageRecord, PackageRepository, PackageStoreError, PackageSummaryRecord,
    SqlxPackageRepository,
};
pub use plans::{PlanRepository, PlanStoreError, PlanUsageRecord, SqlxPlanRepository};
pub use publisher_keys::{
    publisher_key_proof_message, PublisherKeyChallengeRecord, PublisherKeyRecord,
    PublisherKeyRegistrationInput, PublisherKeyRepository, PublisherKeyStoreError,
    SqlxPublisherKeyRepository,
};
pub use publishers::{
    PublisherMemberRecord, PublisherRecord, PublisherRepository, PublisherStoreError,
    PublisherTransferRecord, SqlxPublisherRepository,
};
pub use releases::{
    valid_release_submission, PublicReleaseRevocationRecord, PublisherReleaseItemRecord,
    PublisherReleasePageRecord, ReleaseAdvisoryRecord, ReleaseModerationRecord, ReleaseRecord,
    ReleaseRepository, ReleaseReviewRecord, ReleaseStoreError, ReleaseSubmissionInput,
    ReleaseSubmissionOutcome, ReleaseVerificationRecord, SqlxReleaseRepository,
};
pub use step_up::{
    OAuthCallbackConsumption, SqlxStepUpRepository, StepUpGrantError, StepUpOAuthStateRecord,
    StepUpRepository, StepUpTarget,
};
pub use temporary_log_approval::{
    SqlxTemporaryLogApprovalRepository, TemporaryApprovalStart, TemporaryApprovalStarted,
    TemporaryLogApprovalRepository, TemporaryLogApprovalResult, TemporaryLogApprovalStoreError,
};

pub use uploads::{
    SqlxUploadRepository, UploadCaptureRecord, UploadCompletionPreparation, UploadRepository,
    UploadReservationRecord, UploadStoreError,
};
pub use workers::{
    PublicationClaimRecord, PublicationOutcome, ReleasePresentationRecord, SqlxWorkerRepository,
    VerificationOutcome, WorkerJobRecord, WorkerRepository, WorkerStoreError,
};

pub use workspace::{
    ObservedRecord, SqlxWorkspaceRepository, WorkspaceChangesPage, WorkspaceMutation,
    WorkspaceQuota, WorkspaceRepository, WorkspaceSnapshot, WorkspaceStoreError,
};

pub use legacy_sync::{
    allowed_collection, valid_collection_key, valid_plugin_id,
    validate as validate_legacy_sync_record, LegacyObservedRecord, LegacySyncChangesPage,
    LegacySyncMutation, LegacySyncPrecondition, LegacySyncRepository, LegacySyncSnapshot,
    LegacySyncStoreError, SqlxLegacySyncRepository, ALLOWED_COLLECTIONS, AUTOMATION_PROFILES,
    MAX_AUTOMATION_PROFILE_VALUE_BYTES, MAX_CHANGES, MAX_RECORDS, PLUGIN_SELECTIONS,
};

pub use backups::{
    BackupAssetExport, BackupManifestParts, BackupMediaExportRow, BackupMediaVersion,
    BackupRepository, BackupRestoreInput, BackupSectionCounts, BackupStoreError, BackupUsage,
    RestoreAsset, RestoreLibraryDocument, RestoreLibraryVersion, RestoreMediaDocument,
    SqlxBackupRepository, StoredBackupMetadata,
};

pub use catalog_pages::{
    CatalogPageRepository, CatalogPageStoreError, CatalogSummaryReleaseRow, CatalogSummaryRows,
    CatalogVersionRow, CatalogVersionRows, SqlxCatalogPageRepository,
};

pub use catalog_v3::{
    CatalogV3DocumentRow, CatalogV3PluginRow, CatalogV3Repository, CatalogV3StoreError,
    SqlxCatalogV3Repository,
};

pub use local_backup::{
    begin_export_snapshot, database_is_occupied, referenced_objects, sqlite_database_is_occupied,
    sqlite_referenced_objects, LocalBackupObjectReference, LocalBackupResult,
    LocalBackupStoreError,
};

pub use readiness::{applied_migrations, required_columns_accessible, AppliedMigrationRow};

pub use registry::{
    ActiveRegistryGeneration, RegistryFilePointer, RegistryGenerationRecord, RegistryRepository,
    RegistryStoreError, SqlxRegistryRepository,
};

pub use remote::{
    active_session_ids_for_owner, check_remote_ticket_binding, confirm_peer_grant,
    discover_peer_endpoints, issue_remote_ticket, own_peer_endpoint, peer_authorizations_snapshot,
    peer_device_binding_exists, peer_grant_binding_exists, peer_memberships_snapshot,
    publish_peer_endpoint, search_remote_people, IssuedRemoteTicket, PeerGrantConfirmError,
    PeerGrantConfirmResult, PeerPublishError, RemotePeerAuthorizationRow, RemotePeerEndpointRow,
    RemotePeerMembershipRow, RemotePersonSearchRow, RemoteStoreError, RemoteTicketBindingError,
    RemoteTicketIssueError,
};
pub use remote_hosts::{
    create_remote_challenge, create_remote_host, enroll_remote_device, get_remote_host_for_owner,
    insert_remote_audit, list_remote_devices, list_remote_hosts, owned_remote_host,
    remote_host_projection, remote_host_status_for_owner, revoke_remote_device, update_remote_host,
    RemoteDeviceRecord, RemoteEnrollError, RemoteHostDetails, RemoteHostRecord, RemoteHostUpdate,
    RemoteRevokeDeviceError, RemoteUpdateHostError,
};

pub use remote_access::{
    create_remote_invitation, decide_remote_request, list_remote_grants, list_remote_invitations,
    list_remote_requests, list_remote_sessions, redeem_remote_invitation, remote_user_exists,
    revoke_remote_grant, revoke_remote_invitation, revoke_remote_session, update_remote_grant,
    RemoteDecisionError, RemoteGrantRecord, RemoteGrantRevocation, RemoteGrantRevokeError,
    RemoteGrantUpdate, RemoteGrantUpdateError, RemoteInvitationRecord, RemoteRedeemError,
    RemoteRedeemedRequest, RemoteRequestDecision, RemoteRequestRecord, RemoteSessionRecord,
};

pub use snapshots::{
    capture_prepared_rows, SnapshotCandidateFileRow, SnapshotCandidateReleaseLink,
    SnapshotCandidateRow, SnapshotPreparedRow, SnapshotPromotionCheckRow, SnapshotResult,
    SnapshotStoreError, SnapshotVerificationRow,
};

pub use account::{
    AccountBlockersData, AccountDeletionBlockers, AccountExportData, AccountMembershipBlocker,
    AccountRepository, AccountStoreError, SqlxAccountRepository,
};

pub use notifications::{
    NotificationRecord, NotificationRepository, NotificationStoreError, SqlxNotificationRepository,
};
pub use signer_keys::{
    SignerKeyRecord, SignerKeyRepository, SignerKeyStoreError, SqlxSignerKeyRepository,
};
pub use sqlite_account::{migrate_account_support, SqliteAccountRepository};
pub use sqlite_admin::SqliteAdminRepository;
pub use sqlite_assets::{migrate_assets, SqliteAssetRepository};
pub use sqlite_auth_users::{migrate_auth_users, sqlite_load_user_row, sqlite_user_id_for_email};
pub use sqlite_backups::{migrate_backups, SqliteBackupRepository};
pub use sqlite_catalog::SqliteCatalogRepository;
pub use sqlite_catalog_pages::SqliteCatalogPageRepository;
pub use sqlite_catalog_v3::SqliteCatalogV3Repository;
pub use sqlite_integrations::{migrate_integrations, SqliteIntegrationRepository};
pub use sqlite_legacy_sync::{migrate_legacy_sync, SqliteLegacySyncRepository};
pub use sqlite_library::{migrate_library_support, SqliteLibraryRepository};
pub use sqlite_local::{connect_local, connect_local_with_auth, migrate_local, SqliteLocalStore};
pub use sqlite_moderation::SqliteModerationRepository;
pub use sqlite_notifications::{migrate_notifications, SqliteNotificationRepository};
pub use sqlite_overlays::{migrate_library_documents, SqliteOverlayRepository};
pub use sqlite_packages::{migrate_package_support, SqlitePackageRepository};
pub use sqlite_plans::{migrate_plans, SqlitePlanRepository};
pub use sqlite_publication_schema::migrate_publication_pipeline;
pub use sqlite_publisher_keys::SqlitePublisherKeyRepository;
pub use sqlite_publishers::{migrate_publishers, SqlitePublisherRepository};
pub use sqlite_registry::{migrate_registry_mirror, SqliteRegistryRepository};
pub use sqlite_releases::SqliteReleaseRepository;
pub use sqlite_remote_schema::migrate_remote_control;
pub use sqlite_signer_keys::{migrate_signer_keys, SqliteSignerKeyRepository};
pub use sqlite_snapshot_schema::migrate_snapshot_pipeline;
pub use sqlite_step_up::{migrate_step_up, SqliteStepUpRepository};
pub use sqlite_temporary_log_approval::{
    migrate_temporary_log_approvals, SqliteTemporaryLogApprovalRepository,
};
pub use sqlite_uploads::SqliteUploadRepository;
pub use sqlite_workers::SqliteWorkerRepository;
pub use sqlite_workspace::{migrate_workspace, SqliteWorkspaceRepository};
