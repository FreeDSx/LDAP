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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\MoveEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function iterator_to_array;
use function range;
use function sort;

/**
 * @mixin \PHPUnit\Framework\TestCase
 */
trait SubtreeMoveJournalContractTests
{
    private const PEOPLE = 1001;

    private Container $container;

    private CapturingAuditSink $sink;

    private PdoConfig $storage;

    public function test_a_large_renamed_container_journals_each_entry_once_after_itself(): void
    {
        $this->renamePeopleToStaff();

        $this->assertEachMoveJournaledOnce();
    }

    public function test_a_replica_journals_each_entry_of_a_large_renamed_container_once_after_itself(): void
    {
        $this->serve(TestServerOptions::replicaOn($this->storage));

        $this->renamePeopleToStaff();

        $this->assertEachMoveJournaledOnce();
    }

    public function test_every_record_of_a_large_rename_is_audited_in_the_order_journaled(): void
    {
        $this->renamePeopleToStaff();

        self::assertCount(
            self::PEOPLE + 1,
            $this->sink->written,
        );
        self::assertEquals(
            $this->journaled(),
            $this->sink->written,
        );
    }

    private function assertEachMoveJournaledOnce(): void
    {
        $journaled = $this->movesIn($this->journaled());
        self::assertSame(
            ['ou=staff,dc=foo,dc=bar', 'ou=people,dc=foo,dc=bar'],
            $journaled[0],
        );
        sort($journaled);
        self::assertSame(
            $this->expectedMoves(),
            $journaled,
        );
    }

    private function serve(ServerOptions $options): void
    {
        $this->sink = new CapturingAuditSink();
        $this->container = KeyedNamingContexts::in(Container::forServer(
            $options->setChangeJournalConfig(new ChangeJournalConfig($this->sink)),
        ));
    }

    private function openDirectory(PdoConfig $storage): void
    {
        $this->storage = $storage;
        $this->serve(TestServerOptions::forStorage($storage));
        $writer = $this->container->get(WriteEntryInterface::class);

        $this->container->get(TransactionalWriteInterface::class)->atomic(function () use ($writer): void {
            foreach ($this->directory() as $entry) {
                $writer->store($entry);
            }
        });
    }

    /**
     * @return list<Entry>
     */
    private function directory(): array
    {
        return EntryFixture::allWithUuid(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                'ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => ['organizationalUnit'],
                    'ou' => ['people'],
                ],
            ),
            ...array_map(
                static fn(int $i): Entry => Entry::fromArray(
                    "cn=person$i,ou=people,dc=foo,dc=bar",
                    [
                        'objectClass' => ['person'],
                        'cn' => ["person$i"],
                        'sn' => ['surname'],
                    ],
                ),
                range(
                    1,
                    self::PEOPLE,
                ),
            ),
        );
    }

    private function renamePeopleToStaff(): void
    {
        $this->container->get(MoveEntryHandler::class)->handle(
            new MoveCommand(
                new Dn('ou=people,dc=foo,dc=bar'),
                Rdn::create('ou=staff'),
                true,
                null,
            ),
            new WriteContext(
                new AnonToken(),
                new ControlBag(),
            ),
        );
    }

    private function holds(string $dn): bool
    {
        return $this->container->get(ReadEntryInterface::class)->exists(new Dn($dn));
    }

    /**
     * @return list<ChangeRecord>
     */
    private function journaled(): array
    {
        return iterator_to_array(
            $this->container->get(ChangeJournalInterface::class)->read(limit: self::PEOPLE * 2),
            false,
        );
    }

    /**
     * @param list<ChangeRecord> $records
     *
     * @return list<array{string, ?string}> each DN with the one before it
     */
    private function movesIn(array $records): array
    {
        return array_map(
            static fn(ChangeRecord $record): array => [
                $record->change->dn->toString(),
                $record->change->previousDn?->toString(),
            ],
            $records,
        );
    }

    /**
     * @return list<array{string, string}>
     */
    private function expectedMoves(): array
    {
        $moves = [
            ['ou=staff,dc=foo,dc=bar', 'ou=people,dc=foo,dc=bar'],
            ...array_map(
                static fn(int $i): array => [
                    "cn=person$i,ou=staff,dc=foo,dc=bar",
                    "cn=person$i,ou=people,dc=foo,dc=bar",
                ],
                range(
                    1,
                    self::PEOPLE,
                ),
            ),
        ];
        sort($moves);

        return $moves;
    }
}
