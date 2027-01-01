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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\HeldAdds;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\MovedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Write\BulkLoadOptions;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class ChangeRecorderTest extends TestCase
{
    private ChangeRecorder $subject;

    private InMemoryChangeJournal $journal;

    private WriteContext $context;

    protected function setUp(): void
    {
        $this->journal = new InMemoryChangeJournal();
        $this->subject = new ChangeRecorder(
            $this->journal,
            NamingContextRegistry::forServer(),
            new HeldAdds(),
        );
        $this->context = new WriteContext(
            BindToken::fromDn('cn=admin,dc=example,dc=com'),
            new ControlBag(),
        );
    }

    public function test_record_add_journals_an_add_with_the_acting_identity(): void
    {
        $this->subject->recordAdd(
            $this->entry('cn=a,dc=example,dc=com'),
            $this->context,
        );

        $record = $this->onlyRecord();
        self::assertSame(
            ChangeType::Add,
            $record->change->changeType,
        );
        self::assertSame(
            'cn=a,dc=example,dc=com',
            $record->change->dn->toString(),
        );
        self::assertSame(
            'cn=admin,dc=example,dc=com',
            $record->change->authzId->getValue(),
        );
    }

    public function test_only_the_held_adds_of_a_bulk_load_are_journaled_later(): void
    {
        $this->subject->holdAdds();
        $this->subject->recordAdd(
            $this->entry('cn=a,dc=example,dc=com'),
            $this->bulkLoad(),
        );
        $this->subject->recordAdd(
            $this->entry('cn=other,dc=example,dc=com'),
            $this->context,
        );
        $this->subject->recordAdd(
            $this->entry('cn=b,dc=example,dc=com'),
            $this->bulkLoad(),
        );
        $this->subject->appendHeldAdds();

        self::assertSame(
            [
                'cn=other,dc=example,dc=com',
                'cn=a,dc=example,dc=com',
                'cn=b,dc=example,dc=com',
            ],
            $this->journaledDNs(),
        );
    }

    public function test_adds_held_by_an_earlier_attempt_are_not_journaled(): void
    {
        $this->subject->holdAdds();
        $this->subject->recordAdd(
            $this->entry('cn=a,dc=example,dc=com'),
            $this->bulkLoad(),
        );
        $this->subject->holdAdds();
        $this->subject->recordAdd(
            $this->entry('cn=b,dc=example,dc=com'),
            $this->bulkLoad(),
        );
        $this->subject->appendHeldAdds();

        self::assertSame(
            ['cn=b,dc=example,dc=com'],
            $this->journaledDNs(),
        );
    }

    public function test_record_modify_journals_a_modify(): void
    {
        $this->subject->recordModify(
            $this->entry('cn=a,dc=example,dc=com'),
            $this->context,
        );

        self::assertSame(
            ChangeType::Modify,
            $this->onlyRecord()->change->changeType,
        );
    }

    public function test_record_mod_RDNs_journals_the_previous_dn(): void
    {
        $this->subject->recordModRDNs(
            [
                new MovedEntry(
                    $this->entry('cn=new,dc=example,dc=com'),
                    new Dn('cn=old,dc=example,dc=com'),
                ),
            ],
            $this->context,
        );

        $record = $this->onlyRecord();
        self::assertSame(
            ChangeType::ModRdn,
            $record->change->changeType,
        );
        self::assertSame(
            'cn=old,dc=example,dc=com',
            $record->change->previousDn?->toString(),
        );
    }

    public function test_record_mod_RDNs_journals_each_moved_entry_in_the_order_given(): void
    {
        $this->subject->recordModRDNs(
            [
                new MovedEntry(
                    $this->entry('ou=new,dc=example,dc=com'),
                    new Dn('ou=old,dc=example,dc=com'),
                ),
                new MovedEntry(
                    $this->entry('cn=a,ou=new,dc=example,dc=com'),
                    new Dn('cn=a,ou=old,dc=example,dc=com'),
                ),
            ],
            $this->context,
        );

        self::assertSame(
            [
                'ou=old,dc=example,dc=com',
                'cn=a,ou=old,dc=example,dc=com',
            ],
            array_map(
                static fn(ChangeRecord $record): ?string => $record->change->previousDn?->toString(),
                iterator_to_array(
                    $this->journal->read(),
                    false,
                ),
            ),
        );
    }

    public function test_record_deletes_captures_an_independent_pre_image(): void
    {
        $entry = $this->entry('cn=a,dc=example,dc=com');

        $this->subject->recordDeletes(
            [$entry],
            $this->context,
        );

        $preImage = $this->onlyRecord()->change->preImage;
        self::assertNotNull($preImage);
        self::assertNotSame(
            $entry,
            $preImage,
        );
        self::assertSame(
            'a',
            $preImage->get('cn')?->firstValue(),
        );
    }

    public function test_record_deletes_journals_each_entry_in_the_order_given(): void
    {
        $this->subject->recordDeletes(
            [
                $this->entry('cn=child,cn=a,dc=example,dc=com'),
                $this->entry('cn=a,dc=example,dc=com'),
            ],
            $this->context,
        );

        self::assertSame(
            [
                'cn=child,cn=a,dc=example,dc=com',
                'cn=a,dc=example,dc=com',
            ],
            array_map(
                static fn(ChangeRecord $record): string => $record->change->dn->toString(),
                iterator_to_array(
                    $this->journal->read(),
                    false,
                ),
            ),
        );
    }

    public function test_record_deletes_skips_an_entry_without_a_uuid_and_journals_the_rest(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())
            ->method('warning');
        $recorder = new ChangeRecorder(
            $this->journal,
            NamingContextRegistry::forServer(),
            new HeldAdds(),
            $logger,
        );

        $recorder->recordDeletes(
            [
                new Entry(
                    new Dn('cn=b,dc=example,dc=com'),
                    new Attribute('cn', 'b'),
                ),
                $this->entry('cn=a,dc=example,dc=com'),
            ],
            $this->context,
        );

        self::assertSame(
            'cn=a,dc=example,dc=com',
            $this->onlyRecord()->change->dn->toString(),
        );
    }

    #[DataProvider('sharedConfigurationDNs')]
    public function test_a_write_within_the_shared_configuration_is_journaled(string $dn): void
    {
        $this->subject->recordModify(
            $this->entry($dn),
            $this->context,
        );

        self::assertSame(
            $dn,
            $this->onlyRecord()->change->dn->toString(),
        );
    }

    #[DataProvider('nodeLocalDNs')]
    public function test_a_write_to_node_local_configuration_is_left_out_of_the_journal(string $dn): void
    {
        $this->subject->recordModify(
            $this->entry($dn),
            $this->context,
        );

        self::assertSame(
            0,
            $this->journal->latestSeq(),
        );
    }

    public function test_the_bind_state_of_a_node_is_left_out_of_the_journal(): void
    {
        $this->subject->recordModify(
            $this->entry('cn=edge1,' . ConfigDn::Nodes->value),
            $this->bookkeeping(),
        );

        self::assertSame(
            0,
            $this->journal->latestSeq(),
        );
    }

    public function test_the_bind_state_of_an_entry_holding_user_data_is_journaled(): void
    {
        $this->subject->recordModify(
            $this->entry('cn=a,dc=example,dc=com'),
            $this->bookkeeping(),
        );

        self::assertSame(
            'cn=a,dc=example,dc=com',
            $this->onlyRecord()->change->dn->toString(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sharedConfigurationDNs(): iterable
    {
        yield 'the shared subtree' => [ConfigDn::Shared->value];
        yield 'a section' => [ConfigDn::Limits->value];
        yield 'a registered node' => ['cn=edge1,' . ConfigDn::Nodes->value];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeLocalDNs(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'the manager' => [ConfigDn::Manager->value];
        yield 'a system policy' => [ConfigDn::NodePolicy->value];
    }

    public function test_it_skips_and_warns_when_the_entry_has_no_uuid(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())
            ->method('warning');
        $recorder = new ChangeRecorder(
            $this->journal,
            NamingContextRegistry::forServer(),
            new HeldAdds(),
            $logger,
        );

        $recorder->recordAdd(
            new Entry(
                new Dn('cn=a,dc=example,dc=com'),
                new Attribute('cn', 'a'),
            ),
            $this->context,
        );

        self::assertSame(
            0,
            $this->journal->latestSeq(),
        );
    }

    private function entry(string $dn): Entry
    {
        return new Entry(
            new Dn($dn),
            new Attribute('cn', 'a'),
            new Attribute(
                AttributeTypeOid::NAME_ENTRY_UUID,
                '11111111-1111-4111-8111-111111111111',
            ),
        );
    }

    private function bookkeeping(): WriteContext
    {
        return WriteContext::bookkeeping(
            new SystemToken(),
            new ControlBag(),
        );
    }

    private function bulkLoad(): WriteContext
    {
        return WriteContext::bulkLoad(
            new SystemToken(),
            new ControlBag(),
            new BulkLoadOptions(),
        );
    }

    /**
     * @return list<string>
     */
    private function journaledDNs(): array
    {
        return array_map(
            static fn(ChangeRecord $record): string => $record->change->dn->toString(),
            iterator_to_array(
                $this->journal->read(),
                preserve_keys: false,
            ),
        );
    }

    private function onlyRecord(): ChangeRecord
    {
        $records = iterator_to_array($this->journal->read());

        self::assertCount(
            1,
            $records,
        );

        return $records[0];
    }
}
