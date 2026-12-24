<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Logging;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operation\OperationType;
use Psr\Log\LogLevel;

/**
 * Catalog of structured server events emitted via {@see EventLogger}.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ServerEvent: string
{
    case BindSuccess                    = 'ldap.bind.success';
    case BindFailure                    = 'ldap.bind.failure';
    case BindAnonymous                  = 'ldap.bind.anonymous';
    case StartTlsSucceeded              = 'ldap.starttls.succeeded';
    case StartTlsFailed                 = 'ldap.starttls.failed';
    case StartTlsBufferDiscarded        = 'ldap.starttls.buffer_discarded';
    case EntryAdded                     = 'ldap.entry.added';
    case EntryModified                  = 'ldap.entry.modified';
    case EntryDeleted                   = 'ldap.entry.deleted';
    case EntryRenamed                   = 'ldap.entry.renamed';
    case SubtreeDeleted                 = 'ldap.subtree.deleted';
    case SearchAuthorized               = 'ldap.search.authorized';
    case CompareCompleted               = 'ldap.compare.completed';
    case PasswordModifySuccess          = 'ldap.password_modify.success';
    case PasswordModifyFailed           = 'ldap.password_modify.failed';
    case PasswordHashOverLimits         = 'ldap.password.hash_over_limits';
    case CleartextPasswordStorage       = 'ldap.password.cleartext_storage';
    case CredentialHashBelowFloor       = 'ldap.password.credential_hash_below_floor';
    case CleartextBindsAllowed          = 'ldap.network.cleartext_binds';
    case ConfidentialityUnsatisfiable   = 'ldap.network.confidentiality_unsatisfiable';
    case ReplicationConfidentialityUnsatisfiable = 'ldap.network.replication_confidentiality_unsatisfiable';
    case AuthorizationDeniedWrite       = 'ldap.authz.denied.write';
    case AuthorizationDeniedRead        = 'ldap.authz.denied.read';
    case ProxyAuthorizationDenied       = 'ldap.authz.denied.proxy';
    case ControlAuthorizationDenied     = 'ldap.authz.denied.control';
    case CriticalControlRejected        = 'ldap.control.critical.rejected';
    case OperationRefused               = 'ldap.operation.refused';
    case SchemaViolation                = 'ldap.schema.violation';
    case SyncEntrySkipped               = 'ldap.sync.entry_skipped';
    case SyncHistoryDiverged            = 'ldap.sync.history_diverged';
    case PagingSessionEvicted           = 'ldap.paging.session_evicted';
    case MessageDecodeFailed            = 'ldap.message.decode_failed';
    case NoticeOfDisconnectSent         = 'ldap.session.disconnect_notice';
    case SessionEnded                   = 'ldap.session.ended';
    case SessionIdentityMoved           = 'ldap.session.identity_moved';
    case PasswordPolicyBindRefused      = 'ldap.password_policy.bind_refused';
    case PasswordPolicyAccountLocked    = 'ldap.password_policy.account_locked';
    case PasswordPolicyAccountUnlocked  = 'ldap.password_policy.account_unlocked';
    case PasswordPolicyAccountDisabled  = 'ldap.password_policy.account_disabled';
    case PasswordPolicyAccountEnabled   = 'ldap.password_policy.account_enabled';
    case PasswordPolicyExpired          = 'ldap.password_policy.expired';
    case PasswordPolicyMustChange       = 'ldap.password_policy.must_change';
    case PasswordPolicyGraceLogin       = 'ldap.password_policy.grace_login';
    case PasswordPolicyChangeRejected   = 'ldap.password_policy.change_rejected';
    case PasswordPolicyStateNotRecorded = 'ldap.password_policy.state_not_recorded';
    case PasswordPolicyUnreadable       = 'ldap.password_policy.unreadable';
    case PasswordPolicyHistoryUnreadable = 'ldap.password_policy.history_unreadable';
    case EntrySkipped                   = 'storage.import.entry_skipped';
    case BulkImportCompleted            = 'storage.import.completed';
    case BulkImportFailed               = 'storage.import.failed';
    case JournalPruned                  = 'storage.journal.pruned';
    case JournalPruneFailed             = 'storage.journal.prune_failed';
    case AuditWriteFailed               = 'storage.journal.audit_failed';
    case WriteTimeout                   = 'server.client.write_timeout';
    case IdleTimeout                    = 'server.client.idle_timeout';
    case ReadTimeout                    = 'server.client.read_timeout';
    case ServerStarted                  = 'server.started';
    case StartRefused                   = 'server.start_refused';
    case ServerAcceptFailed             = 'server.accept_failed';
    case ServerAcceptRecovered          = 'server.accept_recovered';
    case ShutdownStarted                = 'server.shutdown.started';
    case ShutdownDraining               = 'server.shutdown.draining';
    case ShutdownForced                 = 'server.shutdown.forced';
    case ShutdownCompleted              = 'server.shutdown.completed';
    case ProcessRestartDelayed          = 'server.process.restart_delayed';
    case ClientConnected                = 'server.client.connected';
    case ClientRejected                 = 'server.client.rejected';
    case ClientTlsFailed                = 'server.client.tls_failed';
    case ClientError                    = 'server.client.error';
    case ClientNotifyFailed             = 'server.client.notify_failed';
    case ClientClosed                   = 'server.client.closed';
    case ClientReloadFollowed           = 'server.client.reload_followed';
    case ReloadApplied                  = 'server.reload.applied';
    case ReloadFailed                   = 'server.reload.failed';
    case ReloadIgnored                  = 'server.reload.ignored';
    case ReloadNotAdopted               = 'server.reload.not_adopted';
    case MetricsSnapshotFailed          = 'server.metrics.snapshot_failed';
    case MetricsSnapshotRecovered       = 'server.metrics.snapshot_recovered';
    case MetricsChannelUnavailable      = 'server.metrics.channel_unavailable';
    case TaskFailed                     = 'server.task.failed';
    case TaskStarted                    = 'server.task.started';
    case TaskRestarted                  = 'server.task.restarted';
    case TaskStopped                    = 'server.task.stopped';
    case ReplicaSyncStarted             = 'server.replica.sync_started';
    case ReplicaSyncStopped             = 'server.replica.sync_stopped';
    case ReplicaSyncFailed              = 'server.replica.sync_failed';
    case ReplicaSyncHalted              = 'server.replica.sync_halted';
    case ReplicaIdleReconnect           = 'server.replica.idle_reconnect';
    case ReplicaForwardFailed           = 'server.replica.forward_failed';
    case ReplicaCredentialsRefused      = 'server.replica.credentials_refused';
    case ReplicaPasswordRotated         = 'server.replica.password_rotated';
    case ReplicaRotationFailed          = 'server.replica.rotation_failed';
    case SocketUnusable                 = 'server.socket.unusable';
    case ConcurrencyLimited             = 'server.concurrency_limited';
    case ConfigOverridden               = 'server.config.overridden';
    case SharedConfigNotAdopted         = 'server.config.not_adopted';
    case NodeTakenOver                  = 'server.config.node_taken_over';
    case NodeRefused                    = 'server.config.node_refused';
    case CredentialPolicyRefused        = 'server.config.credential_policy_refused';
    case CredentialPolicyRefusesEveryone = 'server.config.credential_policy_refuses_everyone';

    public function level(): string
    {
        return match ($this) {
            self::StartRefused,
            self::ServerAcceptFailed,
            self::ClientError,
            self::ReloadFailed,
            self::ReloadNotAdopted,
            self::TaskFailed,
            self::ReplicaSyncHalted,
            self::AuditWriteFailed,
            self::SocketUnusable => LogLevel::ERROR,
            self::PasswordPolicyAccountLocked,
            self::StartTlsBufferDiscarded,
            self::SyncEntrySkipped,
            self::SyncHistoryDiverged,
            self::BulkImportFailed,
            self::JournalPruneFailed,
            self::ShutdownForced,
            self::ProcessRestartDelayed,
            self::TaskRestarted,
            self::ClientRejected,
            self::ClientTlsFailed,
            self::ClientNotifyFailed,
            self::MetricsSnapshotFailed,
            self::ReplicaSyncFailed,
            self::ReplicaForwardFailed,
            self::ReplicaCredentialsRefused,
            self::ReplicaRotationFailed,
            self::PasswordHashOverLimits,
            self::CleartextPasswordStorage,
            self::CredentialHashBelowFloor,
            self::CleartextBindsAllowed,
            self::ConfidentialityUnsatisfiable,
            self::ReplicationConfidentialityUnsatisfiable,
            self::PasswordPolicyStateNotRecorded,
            self::PasswordPolicyUnreadable,
            self::PasswordPolicyHistoryUnreadable,
            self::ConcurrencyLimited,
            self::ConfigOverridden,
            self::SharedConfigNotAdopted,
            self::NodeTakenOver,
            self::CredentialPolicyRefusesEveryone => LogLevel::WARNING,
            self::BindFailure,
            self::StartTlsFailed,
            self::PasswordModifyFailed,
            self::AuthorizationDeniedWrite,
            self::AuthorizationDeniedRead,
            self::ProxyAuthorizationDenied,
            self::ControlAuthorizationDenied,
            self::CriticalControlRejected,
            self::OperationRefused,
            self::SchemaViolation,
            self::MessageDecodeFailed,
            self::NoticeOfDisconnectSent,
            self::SessionEnded,
            self::WriteTimeout,
            self::IdleTimeout,
            self::ReadTimeout,
            self::PagingSessionEvicted,
            self::PasswordPolicyBindRefused,
            self::PasswordPolicyAccountDisabled,
            self::PasswordPolicyExpired,
            self::PasswordPolicyChangeRejected,
            self::NodeRefused,
            self::CredentialPolicyRefused => LogLevel::NOTICE,
            default => LogLevel::INFO,
        };
    }

    /**
     * What happened. Meant for a person reading the log. The event's name is in the record's context.
     */
    public function messageTemplate(): string
    {
        return match ($this) {
            self::BindSuccess => 'A bind authenticated a user.',
            self::BindFailure => 'A bind failed to authenticate.',
            self::BindAnonymous => 'An anonymous bind was performed.',
            self::StartTlsSucceeded => 'TLS was negotiated on the connection.',
            self::StartTlsFailed => 'A StartTLS request was rejected.',
            self::StartTlsBufferDiscarded => 'Plaintext sent behind a StartTLS request was discarded unread.',
            self::EntryAdded => 'An entry was added.',
            self::EntryModified => 'An entry was modified.',
            self::EntryDeleted => 'An entry was deleted.',
            self::EntryRenamed => 'An entry was renamed or moved.',
            self::SubtreeDeleted => 'A subtree delete removed entries.',
            self::SearchAuthorized => 'A search completed after authorization.',
            self::CompareCompleted => 'A compare completed.',
            self::PasswordModifySuccess => 'A password was modified.',
            self::PasswordModifyFailed => 'A password modify was rejected.',
            self::PasswordHashOverLimits => 'A stored password hash was over the hash limits and was not verified.',
            self::CleartextPasswordStorage => 'Passwords are stored as cleartext under the configured scheme.',
            self::CredentialHashBelowFloor => 'The configured scheme hashes below the manager and node minimum cost.',
            self::CleartextBindsAllowed => 'The listener accepts credential binds over an unprotected connection.',
            self::ConfidentialityUnsatisfiable => 'The listener requires a protected connection it can never provide.',
            self::ReplicationConfidentialityUnsatisfiable
                => 'Replication requires a protected connection no listener offers.',
            self::AuthorizationDeniedWrite => 'Access control denied a write.',
            self::AuthorizationDeniedRead => 'Access control denied a read.',
            self::ProxyAuthorizationDenied => 'Proxied authorization was denied.',
            self::ControlAuthorizationDenied => 'Access control denied a control.',
            self::CriticalControlRejected => 'A critical control the server does not support or will not apply was rejected.',
            self::OperationRefused => 'An operation was refused before it was processed.',
            self::SchemaViolation => 'An add or modify violated the schema.',
            self::SyncEntrySkipped => 'An entry was left out of a content synchronization.',
            self::SyncHistoryDiverged => 'A sync consumer read changes this server no longer has and is sent a full refresh.',
            self::PagingSessionEvicted => 'The least recently started paged search was discarded to make room for another.',
            self::MessageDecodeFailed => 'A message could not be decoded.',
            self::NoticeOfDisconnectSent => 'A notice of disconnection was sent to the client.',
            self::SessionEnded => 'A session was ended because the account it bound as can no longer be used.',
            self::SessionIdentityMoved => 'A session followed the account it bound as to the entry\'s new DN.',
            self::PasswordPolicyBindRefused => 'A bind was refused by the state of its account.',
            self::PasswordPolicyAccountLocked => 'An account was locked by the password policy.',
            self::PasswordPolicyAccountUnlocked => 'A locked out account was unlocked.',
            self::PasswordPolicyAccountDisabled => 'An account was disabled.',
            self::PasswordPolicyAccountEnabled => 'An account was enabled.',
            self::PasswordPolicyExpired => 'A bind was refused because the password has expired.',
            self::PasswordPolicyMustChange => 'The password was reset and must be changed before anything else.',
            self::PasswordPolicyGraceLogin => 'A bind used one of an expired password\'s grace logins.',
            self::PasswordPolicyChangeRejected => 'A password change was rejected by the password policy.',
            self::PasswordPolicyStateNotRecorded => 'A bind\'s password policy state was not written to its entry.',
            self::PasswordPolicyUnreadable => 'A bind was refused because the password policy governing its entry could not be read.',
            self::PasswordPolicyHistoryUnreadable => 'A password change dropped a password history value that could not be read.',
            self::EntrySkipped => 'Seeding left an entry that already exists untouched.',
            self::BulkImportCompleted => 'Seeding committed.',
            self::BulkImportFailed => 'Seeding failed and was rolled back.',
            self::JournalPruned => 'The change journal was pruned.',
            self::JournalPruneFailed => 'Pruning the change journal failed.',
            self::AuditWriteFailed => 'A committed change record could not be written to the audit sink.',
            self::WriteTimeout => 'The connection was closed because the client stopped reading.',
            self::IdleTimeout => 'The connection was closed after being idle too long.',
            self::ReadTimeout => 'The connection was closed because a request took too long to arrive.',
            self::ServerStarted => 'The server process has started and is now accepting clients.',
            self::StartRefused => 'The server refused to start with its configuration.',
            self::ServerAcceptFailed => 'Failed to accept incoming connection.',
            self::ServerAcceptRecovered => 'Accepting incoming connections recovered.',
            self::ShutdownStarted => 'The server shutdown process has started.',
            self::ShutdownDraining => 'Accept loop ended, draining active connections.',
            self::ShutdownForced => 'Shutdown timeout exceeded, forcing close of active connections.',
            self::ShutdownCompleted => 'The server shutdown process has completed.',
            self::ProcessRestartDelayed => 'A process that ended soon after starting waited before restarting.',
            self::ClientConnected => 'A new client has connected.',
            self::ClientRejected => 'A client connection was rejected.',
            self::ClientTlsFailed => 'Unable to negotiate TLS with the client. Closing connection.',
            self::ClientError => 'Unhandled error while handling client connection.',
            self::ClientNotifyFailed => 'Unexpected error while notifying client of shutdown.',
            self::ClientClosed => 'The client connection has closed.',
            self::ClientReloadFollowed => 'A client connection applied the reloaded configuration.',
            self::ReloadApplied => 'Server configuration reloaded. New connections will use the updated configuration.',
            self::ReloadFailed => 'Configuration reload failed. Keeping the current configuration.',
            self::ReloadIgnored => 'Received a reload signal, but there is nothing to reload. Ignoring.',
            self::ReloadNotAdopted => 'The reloaded configuration could not be adopted; serving no clients until a reload succeeds.',
            self::MetricsSnapshotFailed => 'Publishing the metrics snapshot failed.',
            self::MetricsSnapshotRecovered => 'Publishing the metrics snapshot recovered.',
            self::MetricsChannelUnavailable => 'A forked process got no metrics channel; its metrics will not reach cn=monitor.',
            self::TaskFailed => 'A background task failed.',
            self::TaskStarted => 'A background task started.',
            self::TaskRestarted => 'A background task that ended was started again.',
            self::TaskStopped => 'A background task stopped.',
            self::ReplicaSyncStarted => 'The replica started syncing with its primary.',
            self::ReplicaSyncStopped => 'The replica stopped syncing with its primary.',
            self::ReplicaSyncFailed => 'The replica\'s sync with its primary failed and will be retried.',
            self::ReplicaSyncHalted => 'The replica stopped syncing with its primary until it is restarted.',
            self::ReplicaIdleReconnect => 'The replica is reconnecting to a primary silent for the idle timeout.',
            self::ReplicaForwardFailed => 'Forwarding password policy state to the primary failed and will be retried.',
            self::ReplicaCredentialsRefused
                => 'The primary refused every password of the replica, which may be disabled or need registering again.',
            self::ReplicaPasswordRotated => 'The replica changed its own password on its primary.',
            self::ReplicaRotationFailed => 'The replica could not change its own password and will try again while asked to.',
            self::SocketUnusable => 'The existing socket cannot be used. To run the LDAP server, you must remove the existing socket.',
            self::ConcurrencyLimited => 'The configuration limits how many clients the server can serve at once.',
            self::ConfigOverridden => 'Settings stored in the directory replace configured options that differ.',
            self::SharedConfigNotAdopted => 'A replica could not adopt a section of the shared configuration.',
            self::NodeTakenOver => 'The server took over a read-only node registered under its id, dropping its password.',
            self::NodeRefused => 'A node\'s bind was refused or its session ended.',
            self::CredentialPolicyRefused => 'A read-only node\'s credential policy refused an account.',
            self::CredentialPolicyRefusesEveryone
                => 'A read-only node\'s credential policy refuses every account as an administrator.',
        };
    }

    /**
     * Maps a write {@see OperationType} to its corresponding success event; returns null for non-write types.
     */
    public static function fromWriteOperationType(OperationType $type): ?self
    {
        return match ($type) {
            OperationType::Add => self::EntryAdded,
            OperationType::Modify => self::EntryModified,
            OperationType::Delete => self::EntryDeleted,
            OperationType::ModifyDn => self::EntryRenamed,
            default => null,
        };
    }

    /**
     * Discriminates a caught OperationException into the matching event; returns $fallback (null by default) for codes
     * that aren't audit-worthy (e.g. NO_SUCH_OBJECT, ENTRY_ALREADY_EXISTS).
     */
    public static function fromOperationException(
        OperationException $e,
        self $denialEvent,
        ?self $fallback = null,
    ): ?self {
        return match ($e->getCode()) {
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS => $denialEvent,
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION => self::CriticalControlRejected,
            default => $fallback,
        };
    }
}
