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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Control\Sync\SyncStateControl;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Result\EntryResult;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\ReconcilingChangeApplier;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class ReconcilingChangeApplierTest extends TestCase
{
    private const DN = 'cn=alice,dc=example,dc=com';

    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const POLICY_DN = 'cn=policy,dc=example,dc=com';

    private ChangeApplierInterface&MockObject $baseApplier;

    private ReplicaPasswordStateStoreInterface&MockObject $passwordStateStore;

    private ReadBackendInterface&MockObject $backend;

    private RecordingLogger $logger;

    private ReconcilingChangeApplier $subject;

    protected function setUp(): void
    {
        $this->baseApplier = $this->createMock(ChangeApplierInterface::class);
        $this->passwordStateStore = $this->createMock(ReplicaPasswordStateStoreInterface::class);
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->logger = new RecordingLogger();
        $this->subject = new ReconcilingChangeApplier(
            $this->baseApplier,
            $this->passwordStateStore,
            new PasswordPolicyResolver(
                $this->backend,
                new DefaultPolicySource(
                    $this->createStub(ReadBackendInterface::class),
                    new PasswordPolicy(lockout: new PasswordLockoutRules(duration: 60)),
                ),
            ),
            $this->logger,
        );
    }

    public function test_begin_refresh_delegates_to_the_base_applier(): void
    {
        $this->baseApplier
            ->expects(self::once())
            ->method('beginRefresh');

        $this->subject->beginRefresh();
    }

    public function test_reconcile_delegates_to_the_base_applier(): void
    {
        $this->baseApplier
            ->expects(self::once())
            ->method('reconcile');

        $this->subject->reconcile();
    }

    public function test_complete_refresh_delegates_to_the_base_applier(): void
    {
        $this->baseApplier
            ->expects(self::once())
            ->method('completeRefresh');

        $this->subject->completeRefresh();
    }

    public function test_apply_delegates_the_result_to_the_base_applier(): void
    {
        $result = $this->syncResult(
            SyncStateControl::STATE_ADD,
            $this->entry(),
        );
        $session = $this->session();

        $this->baseApplier
            ->expects(self::once())
            ->method('apply')
            ->with(
                $result,
                $session,
            );

        $this->subject->apply(
            $result,
            $session,
        );
    }

    public function test_an_add_reconciles_the_local_state_against_the_entry(): void
    {
        $this->passwordStateStore
            ->expects(self::once())
            ->method('discardIfSuperseded')
            ->with(
                self::UUID,
                self::callback(static fn(UserPasswordState $state): bool => $state->lockout->isLocked()),
            );

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_ADD,
                $this->lockedEntry(),
            ),
            $this->session(),
        );
    }

    public function test_a_modify_reconciles_the_local_state_against_the_entry(): void
    {
        $this->passwordStateStore
            ->expects(self::once())
            ->method('discardIfSuperseded');

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                $this->lockedEntry(),
            ),
            $this->session(),
        );
    }

    public function test_a_locked_entry_is_reconciled_with_the_lockout_rules_of_its_policy(): void
    {
        $this->passwordStateStore
            ->expects(self::once())
            ->method('discardIfSuperseded')
            ->with(
                self::UUID,
                self::isInstanceOf(UserPasswordState::class),
                self::callback(static fn(PasswordLockoutRules $lockout): bool => $lockout->duration === 60),
            );

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                $this->lockedEntry(),
            ),
            $this->session(),
        );
    }

    public function test_a_locked_entry_whose_policy_cannot_be_read_is_reconciled_as_never_lapsing(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->notAPolicy());
        $this->passwordStateStore
            ->expects(self::once())
            ->method('discardIfSuperseded')
            ->with(
                self::UUID,
                self::isInstanceOf(UserPasswordState::class),
                self::callback(static fn(PasswordLockoutRules $lockout): bool => $lockout->duration === null),
            );

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                $this->lockedEntryUnderPolicy(),
            ),
            $this->session(),
        );
    }

    public function test_a_locked_entry_whose_policy_cannot_be_read_logs_a_warning(): void
    {
        $this->backend
            ->method('get')
            ->willReturn($this->notAPolicy());

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                $this->lockedEntryUnderPolicy(),
            ),
            $this->session(),
        );

        self::assertSame(
            [LogLevel::WARNING],
            array_column(
                $this->logger->records,
                'level',
            ),
        );
    }

    public function test_an_entry_without_a_lock_is_reconciled_without_its_policy(): void
    {
        $this->passwordStateStore
            ->expects(self::once())
            ->method('discardIfSuperseded')
            ->with(
                self::UUID,
                self::isInstanceOf(UserPasswordState::class),
                self::callback(static fn(PasswordLockoutRules $lockout): bool => $lockout->duration === null),
            );

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                $this->entry(),
            ),
            $this->session(),
        );
    }

    public function test_a_present_marker_does_not_reconcile(): void
    {
        $this->passwordStateStore
            ->expects(self::never())
            ->method('discardIfSuperseded');

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_PRESENT,
                $this->entry(),
            ),
            $this->session(),
        );
    }

    public function test_a_delete_does_not_reconcile(): void
    {
        $this->baseApplier
            ->expects(self::once())
            ->method('apply');
        $this->passwordStateStore
            ->expects(self::never())
            ->method('discardIfSuperseded');

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_DELETE,
                $this->entry(),
            ),
            $this->session(),
        );
    }

    public function test_an_id_set_passes_through_to_the_base_applier(): void
    {
        $idSet = $this->createMock(SyncIdSetResult::class);
        $session = $this->session();

        $this->baseApplier
            ->expects(self::once())
            ->method('applyIdSet')
            ->with(
                $idSet,
                $session,
            );
        $this->passwordStateStore
            ->expects(self::never())
            ->method('discardIfSuperseded');

        $this->subject->applyIdSet(
            $idSet,
            $session,
        );
    }

    private function entry(): Entry
    {
        return new Entry(
            self::DN,
            new Attribute('cn', 'alice'),
        );
    }

    private function lockedEntry(): Entry
    {
        return new Entry(
            self::DN,
            new Attribute('cn', 'alice'),
            new Attribute(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                '20260520120000Z',
            ),
        );
    }

    private function lockedEntryUnderPolicy(): Entry
    {
        return $this->lockedEntry()->set(
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
            self::POLICY_DN,
        );
    }

    private function notAPolicy(): Entry
    {
        return new Entry(
            self::POLICY_DN,
            new Attribute(
                'cn',
                'policy',
            ),
        );
    }

    private function syncResult(
        int $state,
        Entry $entry,
    ): SyncEntryResult {
        $message = new LdapMessageResponse(
            1,
            new SearchResultEntry($entry),
            new SyncStateControl(
                $state,
                Uuid::toBinary(self::UUID),
            ),
        );

        return new SyncEntryResult(new EntryResult($message));
    }

    private function session(): Session
    {
        return new Session(
            Session::MODE_LISTEN,
            null,
        );
    }
}
