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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OutsideSharedConfigurationException;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Search\Result\EntryResult;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigApplier;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SharedConfigApplierTest extends TestCase
{
    use ServerContainerTrait;

    private const UUID_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const UUID_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    private const UUID_C = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

    private const USER_DN = 'cn=user,dc=example,dc=com';

    private const STAFF_DN = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

    private ReadEntryInterface $reader;

    private WriteEntryInterface $writer;

    private SharedConfigApplier $subject;

    protected function setUp(): void
    {
        $this->reader = $this->fromContainer(ReadEntryInterface::class);
        $this->writer = $this->fromContainer(WriteEntryInterface::class);
        $this->subject = new SharedConfigApplier(
            $this->fromContainer(ListEntryInterface::class),
            $this->writer,
            $this->reader,
            $this->fromContainer(TransactionalWriteInterface::class),
            $this->fromContainer(DeferredLinksInterface::class),
            $this->fromContainer(SchemaFingerprintRecorder::class),
        );
    }

    public function test_an_added_entry_is_stored_under_the_uuid_the_provider_sent(): void
    {
        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_ADD,
                ConfigDn::Limits->value,
                self::UUID_A,
            ),
            $this->persistSession(),
        );

        self::assertSame(
            self::UUID_A,
            $this->uuidAt(ConfigDn::Limits->value),
        );
    }

    public function test_an_entry_outside_the_shared_configuration_halts_the_sync_without_storing_it(): void
    {
        $this->expectException(OutsideSharedConfigurationException::class);

        try {
            $this->subject->apply(
                $this->syncResult(
                    SyncStateControl::STATE_ADD,
                    self::USER_DN,
                    self::UUID_A,
                ),
                $this->persistSession(),
            );
        } finally {
            self::assertNull($this->uuidAt(self::USER_DN));
        }
    }

    public function test_an_entry_the_replica_holds_under_another_uuid_is_replaced_by_the_providers(): void
    {
        $this->writer->store($this->entry(
            ConfigDn::Limits->value,
            self::UUID_B,
        ));

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                ConfigDn::Limits->value,
                self::UUID_A,
            ),
            $this->persistSession(),
        );

        self::assertSame(
            self::UUID_A,
            $this->uuidAt(ConfigDn::Limits->value),
        );
    }

    public function test_a_copy_held_at_another_dn_in_the_shared_configuration_is_moved_to_the_providers_dn(): void
    {
        $this->writer->store($this->entry(
            ConfigDn::Auth->value,
            self::UUID_A,
        ));

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_MODIFY,
                ConfigDn::Limits->value,
                self::UUID_A,
            ),
            $this->persistSession(),
        );

        self::assertSame(
            [
                self::UUID_A,
                null,
            ],
            [
                $this->uuidAt(ConfigDn::Limits->value),
                $this->uuidAt(ConfigDn::Auth->value),
            ],
        );
    }

    public function test_an_entry_outside_the_shared_configuration_holding_the_uuid_halts_the_sync_and_is_kept(): void
    {
        $this->writer->store($this->entry(
            self::USER_DN,
            self::UUID_A,
        ));

        try {
            $this->subject->apply(
                $this->syncResult(
                    SyncStateControl::STATE_ADD,
                    ConfigDn::Limits->value,
                    self::UUID_A,
                ),
                $this->persistSession(),
            );
            self::fail('The sync was expected to halt.');
        } catch (OutsideSharedConfigurationException $e) {
            self::assertSame(
                [
                    self::USER_DN,
                    self::UUID_A,
                    null,
                ],
                [
                    $e->dn->toString(),
                    $this->uuidAt(self::USER_DN),
                    $this->uuidAt(ConfigDn::Limits->value),
                ],
            );
        }
    }

    public function test_a_delete_removes_the_entry_held_under_its_uuid(): void
    {
        $this->writer->store($this->entry(
            ConfigDn::Limits->value,
            self::UUID_A,
        ));

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_DELETE,
                ConfigDn::Limits->value,
                self::UUID_A,
            ),
            $this->persistSession(),
        );

        self::assertNull($this->uuidAt(ConfigDn::Limits->value));
    }

    public function test_a_delete_leaves_an_entry_outside_the_shared_configuration(): void
    {
        $this->writer->store($this->entry(
            self::USER_DN,
            self::UUID_A,
        ));

        $this->subject->applyIdSet(
            $this->idSet(
                [self::UUID_A],
                deleted: true,
            ),
            $this->persistSession(),
        );

        self::assertSame(
            self::UUID_A,
            $this->uuidAt(self::USER_DN),
        );
    }

    public function test_a_refresh_removes_what_it_did_not_announce_and_keeps_the_rest(): void
    {
        $this->writer->store($this->entry(
            ConfigDn::Limits->value,
            self::UUID_A,
        ));
        $this->writer->store($this->entry(
            ConfigDn::Auth->value,
            self::UUID_B,
        ));
        $this->writer->store($this->entry(
            ConfigDn::Password->value,
            self::UUID_C,
        ));
        $this->writer->store($this->entry(
            self::USER_DN,
            'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
        ));

        $this->subject->beginRefresh();
        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_PRESENT,
                ConfigDn::Limits->value,
                self::UUID_A,
            ),
            $this->refreshSession(),
        );
        $this->subject->applyIdSet(
            $this->idSet([self::UUID_B]),
            $this->refreshSession(),
        );
        $this->subject->reconcile();

        self::assertSame(
            [
                self::UUID_A,
                self::UUID_B,
                null,
                'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
            ],
            [
                $this->uuidAt(ConfigDn::Limits->value),
                $this->uuidAt(ConfigDn::Auth->value),
                $this->uuidAt(ConfigDn::Password->value),
                $this->uuidAt(self::USER_DN),
            ],
        );
    }

    public function test_an_entry_announced_once_the_refresh_is_complete_does_not_survive_the_next_sweep(): void
    {
        $this->writer->store($this->entry(
            ConfigDn::Limits->value,
            self::UUID_A,
        ));

        $this->subject->applyIdSet(
            $this->idSet([self::UUID_A]),
            $this->persistSession(),
        );
        $this->subject->reconcile();

        self::assertNull($this->uuidAt(ConfigDn::Limits->value));
    }

    public function test_an_assignment_received_ahead_of_its_policys_replacement_follows_it_through_a_delete(): void
    {
        $this->assignStaffHeldAs(self::UUID_A);

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_DELETE,
                self::STAFF_DN,
                self::UUID_A,
            ),
            $this->persistSession(),
        );
        $whileDeleted = $this->assignedPolicy();
        $this->receiveStaffAs(self::UUID_B);

        self::assertSame(
            [
                null,
                self::STAFF_DN,
            ],
            [
                $whileDeleted,
                $this->assignedPolicy(),
            ],
        );
    }

    public function test_an_assignment_follows_its_policy_to_the_entry_replacing_it_under_another_uuid(): void
    {
        $this->assignStaffHeldAs(self::UUID_A);

        $this->receiveStaffAs(self::UUID_B);

        self::assertSame(
            [
                self::UUID_B,
                self::STAFF_DN,
            ],
            [
                $this->uuidAt(self::STAFF_DN),
                $this->assignedPolicy(),
            ],
        );
    }

    public function test_an_assignment_follows_its_policy_through_a_refresh_that_removes_it_as_stale(): void
    {
        $this->assignStaffHeldAs(self::UUID_A);

        $this->subject->beginRefresh();
        $this->subject->reconcile();
        $this->receiveStaffAs(self::UUID_B);

        self::assertSame(
            self::STAFF_DN,
            $this->assignedPolicy(),
        );
    }

    public function test_an_entry_unassigned_while_its_policy_is_gone_stays_unassigned(): void
    {
        $this->assignStaffHeldAs(self::UUID_A);

        $this->subject->applyIdSet(
            $this->idSet(
                [self::UUID_A],
                deleted: true,
            ),
            $this->persistSession(),
        );
        $this->writer->store($this->entry(
            self::USER_DN,
            self::UUID_C,
        ));
        $this->receiveStaffAs(self::UUID_B);

        self::assertNull($this->assignedPolicy());
    }

    public function test_each_change_of_the_schema_sets_records_the_fingerprint_of_those_left(): void
    {
        $recorder = $this->fromContainer(SchemaFingerprintRecorder::class);
        $dn = SchemaSetFixture::dn('acme');

        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_ADD,
                $dn,
                self::UUID_A,
            ),
            $this->persistSession(),
        );
        $isAddRecorded = $recorder->isRecorded();
        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_DELETE,
                $dn,
                self::UUID_A,
            ),
            $this->persistSession(),
        );

        self::assertSame(
            [
                true,
                true,
            ],
            [
                $isAddRecorded,
                $recorder->isRecorded(),
            ],
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        // The shipped schema is what makes an assignment a link.
        return new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:')));
    }

    /**
     * Stores the policy, then a user assigned it.
     */
    private function assignStaffHeldAs(string $uuid): void
    {
        $this->receiveStaffAs($uuid);

        $user = $this->entry(
            self::USER_DN,
            self::UUID_C,
        );
        $user->set(
            'freeDSxPasswordPolicy',
            self::STAFF_DN,
        );
        $this->writer->store($user);
    }

    private function receiveStaffAs(string $uuid): void
    {
        $this->subject->apply(
            $this->syncResult(
                SyncStateControl::STATE_ADD,
                self::STAFF_DN,
                $uuid,
            ),
            $this->persistSession(),
        );
    }

    private function assignedPolicy(): ?string
    {
        return $this->reader
            ->find((new Dn(self::USER_DN))->normalize())
            ?->get('freeDSxPasswordPolicy')
            ?->firstValue();
    }

    private function uuidAt(string $dn): ?string
    {
        return $this->reader
            ->find((new Dn($dn))->normalize())
            ?->getUuid();
    }

    private function entry(
        string $dn,
        string $uuid,
    ): Entry {
        return new Entry(
            $dn,
            new Attribute(
                'objectClass',
                'top',
                'freeDSxServerConfig',
            ),
            new Attribute(
                'cn',
                (new Dn($dn))->getRdn()->getValue(),
            ),
            new Attribute(
                'entryUUID',
                $uuid,
            ),
        );
    }

    private function syncResult(
        int $state,
        string $dn,
        string $uuid,
    ): SyncEntryResult {
        return new SyncEntryResult(new EntryResult(new LdapMessageResponse(
            1,
            new SearchResultEntry($state === SyncStateControl::STATE_ADD || $state === SyncStateControl::STATE_MODIFY
                ? $this->entry(
                    $dn,
                    $uuid,
                )
                : new Entry($dn)),
            new SyncStateControl(
                $state,
                Uuid::toBinary($uuid),
            ),
        )));
    }

    /**
     * @param list<string> $uuids
     */
    private function idSet(
        array $uuids,
        bool $deleted = false,
    ): SyncIdSetResult {
        return new SyncIdSetResult(new LdapMessageResponse(
            1,
            new SyncIdSet(
                array_map(
                    Uuid::toBinary(...),
                    $uuids,
                ),
                $deleted,
            ),
        ));
    }

    private function refreshSession(): Session
    {
        return new Session(
            Session::MODE_LISTEN,
            null,
        );
    }

    private function persistSession(): Session
    {
        return $this->refreshSession()
            ->markRefreshComplete();
    }
}
