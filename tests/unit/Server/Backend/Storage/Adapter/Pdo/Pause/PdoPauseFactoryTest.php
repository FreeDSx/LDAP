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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PausingSqliteTransactions;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\NoStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\PdoPauseFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\SqliteStatementPause;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;

use function defined;

final class PdoPauseFactoryTest extends TestCase
{
    /**
     * @return iterable<string, array{PdoConfig, SleeperInterface}>
     */
    public static function neverPausingProvider(): iterable
    {
        yield 'sqlite with a sleeper that blocks the others' => [
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            new BlockingSleeper(),
        ];
        yield 'mysql with a sleeper that lets the others run' => [
            PdoConfig::forMysql(
                'mysql:host=localhost;dbname=ldap',
                'user',
                'secret',
            ),
            new RecordingSleeper(),
        ];
    }

    public function test_sqlite_transactions_pause_with_a_sleeper_that_lets_the_others_run(): void
    {
        $subject = $this->subject(
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            new RecordingSleeper(),
        );

        self::assertInstanceOf(
            PausingSqliteTransactions::class,
            $subject->transactions(new SqliteDialect()),
        );
    }

    public function test_sqlite_statements_pause_unless_swoole_brings_its_own_driver(): void
    {
        $subject = $this->subject(
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            new RecordingSleeper(),
        );

        self::assertInstanceOf(
            defined('SWOOLE_HOOK_PDO_SQLITE')
                ? NoStatementPause::class
                : SqliteStatementPause::class,
            $subject->statements(),
        );
    }

    #[DataProvider('neverPausingProvider')]
    public function test_the_database_does_the_waiting_otherwise(
        PdoConfig $config,
        SleeperInterface $sleeper,
    ): void {
        $dialect = new SqliteDialect();
        $subject = $this->subject(
            $config,
            $sleeper,
        );

        self::assertSame(
            $dialect,
            $subject->transactions($dialect),
        );
        self::assertInstanceOf(
            NoStatementPause::class,
            $subject->statements(),
        );
    }

    private function subject(
        PdoConfig $config,
        SleeperInterface $sleeper,
    ): PdoPauseFactory {
        return new PdoPauseFactory(
            $config,
            new PdoErrorFactory($config->getDriver()),
            $sleeper,
        );
    }
}
