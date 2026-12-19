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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkWindow;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use Generator;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

final class MysqlEntryLinksTest extends TestCase
{
    use PdoListFixtureTrait;

    private ?ThrowawayMysqlDatabase $database = null;

    private EntryLinks $subject;

    protected function setUp(): void
    {
        $database = ThrowawayMysqlDatabase::create();

        if ($database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $this->database = $database;
        $this->openListStoreOn(
            $database->recordingConnection(),
            $database->config(),
        );
        $this->subject = $this->container->get(EntryLinks::class);
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_a_large_group_after_a_sparse_batch_is_ranged_without_losing_later_entries(): void
    {
        $targets = $this->storeMembers(260);
        $this->store(
            'cn=Large,' . self::BASE,
            new Attribute(
                'member',
                ...$targets,
            ),
        );
        $this->store(
            'cn=Last,' . self::BASE,
            new Attribute(
                'member',
                $targets[0],
            ),
        );
        $statement = $this->pdo->query('SELECT entry_id FROM entries ORDER BY entry_id');
        self::assertNotFalse($statement);
        $rows = array_values($statement->fetchAll(PDO::FETCH_ASSOC));
        $pairs = iterator_to_array(
            $this->subject->hydrating(
                $rows,
                new EntryProjection(linkCap: 250),
            ),
            false,
        );

        self::assertSame(
            $rows,
            array_column(
                $pairs,
                0,
            ),
        );
        self::assertSame(
            array_slice(
                $targets,
                0,
                250,
            ),
            $pairs[count($pairs) - 2][1]['member;range=0-249'],
        );
        self::assertSame(
            ['member' => [$targets[0]]],
            $pairs[count($pairs) - 1][1],
        );
    }

    #[DataProvider('linkReadAhead')]
    public function test_only_a_bounded_read_of_small_rows_can_read_further_ahead_after_a_sparse_batch(
        EntryProjection $projection,
        int $bytes,
        int $readAhead,
    ): void {
        $rows = self::rows($bytes);
        $pairs = $this->subject->hydrating(
            $rows,
            $projection,
        );
        $pairs->rewind();

        self::assertSame(
            99,
            $rows->key(),
        );
        for ($i = 0; $i < 100; $i++) {
            $pairs->next();
        }
        self::assertSame(
            $readAhead,
            $rows->key(),
        );
    }

    /**
     * @return iterable<string, array{EntryProjection, int, int}>
     */
    public static function linkReadAhead(): iterable
    {
        yield 'small rows' => [
            new EntryProjection(),
            100,
            349,
        ];
        yield 'wide rows' => [
            new EntryProjection(),
            8192,
            199,
        ];
        yield 'unbounded links' => [
            EntryProjection::unbounded(),
            100,
            199,
        ];
        yield 'small cap' => [
            new EntryProjection(linkCap: 10),
            100,
            199,
        ];
        yield 'backlinks' => [
            new EntryProjection(backlinks: ['memberOf']),
            100,
            199,
        ];
        yield 'explicit ranges' => [
            new EntryProjection(windows: ['member' => LinkWindow::whole()]),
            100,
            199,
        ];
    }

    /**
     * @return Generator<int, array{entry_id: int, attributes: string}>
     */
    private static function rows(int $bytes): Generator
    {
        $attributes = str_repeat(
            'a',
            $bytes,
        );
        for ($i = 0; $i < 400; $i++) {
            yield [
                'entry_id' => 1000 + $i,
                'attributes' => $attributes,
            ];
        }
    }
}
