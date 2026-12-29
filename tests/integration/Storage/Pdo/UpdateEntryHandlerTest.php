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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LinkKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ComputeUpdateHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\UpdateEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class UpdateEntryHandlerTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private const ADMINS = 'cn=Admins,dc=example,dc=com';

    private UpdateEntryHandler $subject;

    private ComputeUpdateHandler $computed;

    private ReadEntryInterface $reader;

    private RecordingPdo $pdo;

    private EntryWriter $writer;

    private PendingLinkWriter $pending;

    private TransactionalWriteInterface $transaction;

    private LdapImporter $importer;

    protected function setUp(): void
    {
        $this->pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($this->pdo);
        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::sqlite(),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        ));
        $this->subject = $container->get(UpdateEntryHandler::class);
        $this->computed = $container->get(ComputeUpdateHandler::class);
        $this->reader = $container->get(ReadEntryInterface::class);
        $this->writer = $container->get(EntryWriter::class);
        $this->pending = $container->get(PendingLinkWriter::class);
        $this->transaction = $container->get(TransactionalWriteInterface::class);

        $this->importer = $container->get(LdapImporter::class);
        $this->importer->importEntries([
            new Entry(
                new Dn(self::BASE),
                new Attribute('dc', 'example'),
            ),
            $this->person('Bob'),
            $this->person('Carol'),
            new Entry(
                new Dn(self::ADMINS),
                new Attribute('objectClass', 'groupOfNames'),
                new Attribute('cn', 'Admins'),
                new Attribute('member', $this->dnOf('Bob')),
            ),
        ]);
    }

    public function test_adding_a_member_keeps_the_members_already_linked(): void
    {
        $this->modify(new Change(Change::TYPE_ADD, 'member', $this->dnOf('Carol')));

        self::assertEqualsCanonicalizing(
            [$this->dnOf('Bob'), $this->dnOf('Carol')],
            $this->members(),
        );
    }

    public function test_deleting_a_member_leaves_the_rest_linked(): void
    {
        $this->modify(new Change(Change::TYPE_ADD, 'member', $this->dnOf('Carol')));
        $this->modify(new Change(Change::TYPE_DELETE, 'member', $this->dnOf('Bob')));

        self::assertSame(
            [$this->dnOf('Carol')],
            $this->members(),
        );
    }

    public function test_adding_and_deleting_a_member_in_one_modify_keeps_the_others(): void
    {
        $this->modify(
            Change::add(
                'member',
                $this->dnOf('Carol'),
            ),
            Change::delete(
                'member',
                $this->dnOf('Carol'),
            ),
        );

        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    public function test_replacing_the_members_writes_the_attribute_whole(): void
    {
        $this->modify(new Change(Change::TYPE_REPLACE, 'member', $this->dnOf('Carol')));

        self::assertSame(
            [$this->dnOf('Carol')],
            $this->members(),
        );
    }

    public function test_a_modify_reuses_the_locked_row_and_its_storage_identity(): void
    {
        $dialect = new SqliteDialect();
        $queries = [
            'fetchForUpdate' => $dialect->queryFetchEntryForUpdate(),
            'fetchEntry' => $dialect->queryFetchEntry(),
            'entryUuid' => $dialect->queryEntryUuid(),
            'entryId' => $dialect->queryEntryId(),
            'updateAttributes' => $dialect->queryUpdateAttributes(),
            'anyPending' => $dialect->queryAnyPending(true),
            'resolveDNs' => $dialect->queryResolveDNs(1),
            'pendingForOwner' => $dialect->queryPendingNamesForOwner(),
        ];
        $before = $this->queryCounts($queries);

        $this->modify(Change::replace(
            'description',
            'Updated',
        ));

        self::assertSame(
            [
                'fetchForUpdate' => 1,
                'fetchEntry' => 0,
                'entryUuid' => 0,
                'entryId' => 0,
                'updateAttributes' => 1,
                'anyPending' => 0,
                'resolveDNs' => 0,
                'pendingForOwner' => 0,
            ],
            $this->queryDiff(
                $queries,
                $before,
            ),
        );
        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    public function test_a_computed_update_reuses_the_locked_row_and_skips_link_and_pending_checks(): void
    {
        $dialect = new SqliteDialect();
        $queries = [
            'fetchForUpdate' => $dialect->queryFetchEntryForUpdate(false),
            'fetchEntry' => $dialect->queryFetchEntry(),
            'entryUuid' => $dialect->queryEntryUuid(),
            'entryId' => $dialect->queryEntryId(),
            'updateAttributes' => $dialect->queryUpdateAttributes(),
            'anyPending' => $dialect->queryAnyPending(true),
            'resolveDNs' => $dialect->queryResolveDNs(1),
            'pendingForOwner' => $dialect->queryPendingNamesForOwner(),
            ...$this->linkQueries(),
        ];
        $before = $this->queryCounts($queries);

        $this->computed->handle(
            new ComputeUpdateCommand(
                new Dn(self::ADMINS),
                static fn(): array => [Change::replace(
                    'description',
                    'Computed',
                )],
            ),
            new WriteContext(
                new AnonToken(),
                new ControlBag(),
            ),
        );

        self::assertSame(
            [
                'fetchForUpdate' => 1,
                'fetchEntry' => 0,
                'entryUuid' => 0,
                'entryId' => 0,
                'updateAttributes' => 1,
                'anyPending' => 0,
                'resolveDNs' => 0,
                'pendingForOwner' => 0,
                'hydrateLinks' => 0,
                'linkIdsForOwner' => 0,
                'deletePendingForOwner' => 0,
            ],
            $this->queryDiff(
                $queries,
                $before,
            ),
        );
        self::assertSame(
            ['Computed'],
            $this->reader->find((new Dn(self::ADMINS))->normalize())?->get('description')?->getValues(),
        );
        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    public function test_modifying_an_entry_without_links_runs_no_link_hydration_or_restatement_queries(): void
    {
        $queries = $this->linkQueries();
        $before = $this->queryCounts($queries);

        $this->modifyAt(
            $this->dnOf('Carol'),
            Change::replace(
                'description',
                'Updated',
            ),
        );

        self::assertSame(
            [
                'hydrateLinks' => 0,
                'linkIdsForOwner' => 0,
                'deletePendingForOwner' => 0,
            ],
            $this->queryDiff(
                $queries,
                $before,
            ),
        );
    }

    public function test_modifying_an_entry_opens_one_transaction_and_no_savepoint(): void
    {
        $this->pdo->forget();

        $this->modify(Change::replace(
            'description',
            'Updated',
        ));

        self::assertCount(
            1,
            $this->pdo->executedMatching('BEGIN'),
        );
        self::assertSame(
            [],
            $this->pdo->executedMatching('SAVEPOINT'),
        );
    }

    public function test_a_modify_that_fails_midway_is_undone_alone_when_the_transaction_goes_on(): void
    {
        $this->pdo->exec(
            <<<SQL
                CREATE TRIGGER refuse_value BEFORE INSERT ON entry_attribute_values
                WHEN NEW.value_lower = 'refused'
                BEGIN SELECT RAISE(ABORT, 'refused'); END
            SQL,
        );

        $this->transaction->atomic(function (): void {
            $this->modify(Change::replace(
                'description',
                'Kept',
            ));

            try {
                $this->modifyAt(
                    $this->dnOf('Carol'),
                    Change::replace(
                        'description',
                        'Refused',
                    ),
                );
                self::fail('The modify should have been refused.');
            } catch (PDOException) {
            }
        });

        self::assertSame(
            [
                ['Kept'],
                null,
            ],
            [
                $this->reader->find(new Dn(self::ADMINS))?->get('description')?->getValues(),
                $this->reader->find(new Dn($this->dnOf('Carol')))?->get('description')?->getValues(),
            ],
        );
    }

    public function test_modifying_a_groups_description_hydrates_its_links_without_restating_them(): void
    {
        $queries = $this->linkQueries();
        $before = $this->queryCounts($queries);

        $this->modify(Change::replace(
            'description',
            'Updated',
        ));

        self::assertSame(
            [
                'hydrateLinks' => 1,
                'linkIdsForOwner' => 0,
                'deletePendingForOwner' => 0,
            ],
            $this->queryDiff(
                $queries,
                $before,
            ),
        );
        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    public function test_modifying_an_unlinked_attribute_preserves_members_beyond_the_read_cap(): void
    {
        $people = [];
        $members = [];
        for ($i = 0; $i <= EntryProjection::DEFAULT_LINK_CAP; $i++) {
            $person = $this->person("Member-{$i}");
            $people[] = $person;
            $members[] = $person->getDn()->toString();
        }
        $this->importer->importEntries($people);
        $this->modify(Change::replace(
            'member',
            ...$members,
        ));

        $this->modify(Change::replace(
            'description',
            'Updated',
        ));

        $group = $this->reader->find(
            (new Dn(self::ADMINS))->normalize(),
            EntryProjection::unbounded(),
        );
        self::assertEqualsCanonicalizing(
            $members,
            $group?->get('member')?->getValues(),
        );
    }

    public function test_a_whole_link_update_with_pending_values_still_restates_them(): void
    {
        $dn = (new Dn(self::ADMINS))->normalize();
        $entry = $this->reader->find($dn);
        self::assertNotNull($entry);
        $entry->add(
            'member',
            $this->dnOf('Missing'),
        );
        $this->writer->store($entry);
        self::assertSame(
            ['member'],
            $this->pending->unresolvedReferences($dn),
        );

        $this->modify(Change::replace(
            'description',
            'Updated',
        ));

        self::assertSame(
            [],
            $this->pending->unresolvedReferences($dn),
        );
        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    public function test_server_changes_to_linked_attributes_are_not_treated_as_unchanged(): void
    {
        $this->subject->handle(
            new UpdateCommand(
                new Dn(self::ADMINS),
                [Change::replace(
                    'description',
                    'Updated',
                )],
                [Change::replace(
                    'member',
                    $this->dnOf('Carol'),
                )],
            ),
            $this->writerContext(),
        );

        self::assertSame(
            [$this->dnOf('Carol')],
            $this->members(),
        );
    }

    public function test_server_linked_replacements_are_applied_after_client_linked_additions(): void
    {
        $this->subject->handle(
            new UpdateCommand(
                new Dn(self::ADMINS),
                [Change::add(
                    'member',
                    $this->dnOf('Carol'),
                )],
                [Change::replace(
                    'member',
                    $this->dnOf('Bob'),
                )],
            ),
            $this->writerContext(),
        );

        self::assertSame(
            [$this->dnOf('Bob')],
            $this->members(),
        );
    }

    /**
     * @return array<string, string>
     */
    private function linkQueries(): array
    {
        $dialect = new SqliteDialect();

        return [
            'hydrateLinks' => $dialect->queryLinksFor(LinkKeys::span(
                0,
                0,
            )),
            'linkIdsForOwner' => $dialect->queryLinkIdsForOwner(),
            'deletePendingForOwner' => $dialect->queryDeletePendingForOwner(),
        ];
    }

    /**
     * @param array<string, string> $queries
     * @return array<string, int>
     */
    private function queryCounts(array $queries): array
    {
        return array_map(
            fn(string $query): int => count($this->pdo->runsMatching($query)),
            $queries,
        );
    }

    /**
     * @param array<string, string> $queries
     * @param array<string, int> $before
     * @return array<string, int>
     */
    private function queryDiff(
        array $queries,
        array $before,
    ): array {
        $diff = [];
        foreach ($this->queryCounts($queries) as $label => $after) {
            $diff[$label] = $after - $before[$label];
        }

        return $diff;
    }

    /**
     * @return list<string>
     */
    private function members(): array
    {
        return array_values(
            $this->reader
                ->find((new Dn(self::ADMINS))->normalize())
                ?->get('member')
                ?->getValues() ?? [],
        );
    }

    private function modify(Change ...$changes): void
    {
        $this->modifyAt(
            self::ADMINS,
            ...$changes,
        );
    }

    private function modifyAt(
        string $dn,
        Change ...$changes,
    ): void {
        $this->subject->handle(
            new UpdateCommand(
                new Dn($dn),
                $changes,
            ),
            $this->writerContext(),
        );
    }

    /**
     * A client write by an identity that may search the entries its links name.
     */
    private function writerContext(): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn($this->dnOf('Writer')),
            new ControlBag(),
        );
    }

    private function person(string $cn): Entry
    {
        return new Entry(
            new Dn($this->dnOf($cn)),
            new Attribute('objectClass', 'person'),
            new Attribute('cn', $cn),
            new Attribute('sn', $cn),
        );
    }

    private function dnOf(string $cn): string
    {
        return "cn={$cn}," . self::BASE;
    }
}
