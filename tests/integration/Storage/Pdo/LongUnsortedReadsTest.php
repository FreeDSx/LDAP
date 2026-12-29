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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

/**
 * An unsorted list that can take long, with a second connection to find its matches.
 */
final class LongUnsortedReadsTest extends TestCase
{
    use PdoListFixtureTrait;

    private ThrowawaySqliteDatabase $database;

    private RecordingPdo $apart;

    private UnsortedReads $subject;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
        $this->openListStoreOn(
            $this->connect(),
            $this->database->config(),
        );
        $this->pdo->exec('PRAGMA synchronous = OFF');
        // Only a directory that has held this many values is taken for a large one.
        $this->pdo->exec('UPDATE entry_attribute_values SET value_id = 100000 WHERE value_id = 1');
        $this->apart = $this->connect();
        $connections = new StorageConnections(
            new SharedPdoConnectionProvider($this->pdo),
            new SharedPdoConnectionProvider($this->pdo),
            new SharedPdoConnectionProvider($this->apart),
        );
        $this->container = $this->listContainer([StorageConnections::class => $connections]);
        $this->subject = $this->container->get(UnsortedReads::class);
        $this->storeMatches();
    }

    protected function tearDown(): void
    {
        // Windows cannot delete a database that a connection still holds open.
        unset(
            $this->pdo,
            $this->apart,
            $this->container,
            $this->storage,
            $this->subject,
        );
        $this->database->drop();
    }

    public function test_only_keys_are_read_on_the_other_connection(): void
    {
        $entryDNs = self::entryDNs($this->subject->stream($this->longList()));

        self::assertSame(
            self::unsortedRange(
                0,
                149,
            ),
            $entryDNs,
        );
        self::assertNotSame(
            [],
            $this->apart->prepared,
        );
        self::assertSame(
            [],
            $this->apart->preparedMatching('attributes'),
        );
    }

    public function test_a_page_is_filled_past_entries_that_left_the_list_once_their_keys_were_read(): void
    {
        [$entryDNs, $page] = $this->readWhileTwoEntriesLeave(new ReadBounds(slice: new PageSlice(100)));
        $rest = self::entryDNs($this->subject->stream($this->longList(new ReadBounds(slice: new PageSlice(
            100,
            $page?->cursor,
        )))));

        self::assertTrue($page?->hasMore);
        self::assertSame(
            [
                [
                    ...self::unsortedRange(
                        0,
                        98,
                    ),
                    self::unsortedDn(101),
                ],
                self::unsortedRange(
                    102,
                    149,
                ),
            ],
            [$entryDNs, $rest],
        );
    }

    public function test_entries_that_left_the_list_do_not_count_towards_the_lookthrough_limit(): void
    {
        [$entryDNs] = $this->readWhileTwoEntriesLeave(new ReadBounds(lookthroughLimit: 120));

        self::assertSame(
            [
                ...self::unsortedRange(
                    0,
                    98,
                ),
                ...self::unsortedRange(
                    101,
                    122,
                ),
            ],
            $entryDNs,
        );
    }

    /**
     * @return array{list<string>, ?FetchedBatch}
     */
    private function readWhileTwoEntriesLeave(ReadBounds $bounds): array
    {
        $entryDNs = [];
        $fetched = $this->subject
            ->stream($this->longList($bounds))
            ->fetched();

        foreach ($fetched as $entry) {
            if ($entryDNs === []) {
                $this->storage->remove(new Dn(self::unsortedDn(99)));
                $this->storage->remove(new Dn(self::unsortedDn(100)));
            }
            $entryDNs[] = $entry->entry->getDn()->toString();
        }

        return [
            $entryDNs,
            $fetched->getReturn(),
        ];
    }

    private function longList(ReadBounds $bounds = new ReadBounds()): StorageListOptions
    {
        return new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::and(
                Filters::equal(
                    'title',
                    'match',
                ),
                Filters::present('mail'),
            ),
            // Entries that are read with their linked values are read ahead.
            projection: new EntryProjection(attributes: ['title']),
            bounds: $bounds,
        );
    }

    /**
     * More than an AND is driven from, and few enough to not walk every entry instead.
     */
    private function storeMatches(): void
    {
        for ($i = 0; $i < 400; $i++) {
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'title',
                    $i < 150 ? 'match' : 'other',
                ),
                new Attribute(
                    'mail',
                    'x',
                ),
            );
        }
    }

    private function connect(): RecordingPdo
    {
        return new RecordingPdo('sqlite:' . $this->database->path);
    }
}
