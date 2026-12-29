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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\LongReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function sprintf;

final class LongReadsTest extends TestCase
{
    private const ENTRY = <<<SQL
        INSERT INTO entries (entry_id, entry_uuid, lc_dn, dn, naming_context_id)
        VALUES (%d, 'uuid', 'dc=foo', 'dc=foo', 1)
        SQL;

    private const VALUE = <<<SQL
        INSERT INTO entry_attribute_values (value_id, owner_entry_id, attr_name_lower, value_lower, value_original, naming_context_id)
        VALUES (%d, 1, 'cn', 'foo', 'foo', 1)
        SQL;

    private const LINK = <<<SQL
        INSERT INTO entry_attribute_links (rowid, owner_entry_id, attr_name_lower, target_entry_id, backlinked)
        VALUES (%d, 1, 'member', 1, 1)
        SQL;

    private PDO $pdo;

    private PdoStatementPool $apart;

    private LongReads $subject;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($this->pdo);
        $this->apart = self::statementsOf(new PDO('sqlite::memory:'));
        $this->subject = new LongReads(
            $this->apart,
            self::statementsOf($this->pdo),
        );
    }

    public function test_an_empty_directory_has_no_long_reads(): void
    {
        self::assertNull($this->subject->statements());
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function tablesProvider(): array
    {
        return [
            'entries' => [self::ENTRY, 5_000],
            'values' => [self::VALUE, 100_000],
            'links' => [self::LINK, 100_000],
        ];
    }

    #[DataProvider('tablesProvider')]
    public function test_long_reads_run_apart_once_any_table_is_large(
        string $insert,
        int $large,
    ): void {
        $this->pdo->exec(sprintf(
            $insert,
            $large,
        ));

        self::assertSame(
            $this->apart,
            $this->subject->statements(),
        );
    }

    #[DataProvider('tablesProvider')]
    public function test_long_reads_run_with_the_others_while_every_table_is_small(
        string $insert,
        int $large,
    ): void {
        $this->pdo->exec(sprintf(
            $insert,
            $large - 1,
        ));

        self::assertNull($this->subject->statements());
    }

    private static function statementsOf(PDO $pdo): PdoStatementPool
    {
        $provider = new SharedPdoConnectionProvider($pdo);
        $errors = new PdoErrorFactory(PdoDriver::Sqlite);

        return new PdoStatementPool(
            $provider,
            $errors,
            new ConnectionLoss(
                $provider,
                $errors,
            ),
        );
    }
}
