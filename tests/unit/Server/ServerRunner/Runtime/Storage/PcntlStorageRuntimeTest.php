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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\ForkSafeStorageRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\PcntlStorageRuntime;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class PcntlStorageRuntimeTest extends TestCase
{
    private PcntlStorageRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new PcntlStorageRuntime();
    }

    public function test_it_requires_storage_that_survives_a_fork_and_warns_about_none(): void
    {
        $options = TestServerOptions::defaults();

        self::assertEquals(
            new ConfigurationChecks([new ForkSafeStorageRequirement($options)]),
            $this->subject->checks($options),
        );
    }

    public function test_a_transaction_waits_in_the_database(): void
    {
        $dialect = new SqliteDialect();

        self::assertSame(
            $dialect,
            $this->subject->transactions(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
                $dialect,
            ),
        );
    }

    public function test_it_writes_in_place_even_when_configured_to_serialize_swoole_writes(): void
    {
        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $this->subject->writerQueue(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite')->setSerializeSwooleWrites(true),
                new WriteScope(),
                static function (): void {},
            ),
        );
    }
}
