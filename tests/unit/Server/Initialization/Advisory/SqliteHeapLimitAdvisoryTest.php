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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeap;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Initialization\Advisory\SqliteHeapLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use PHPUnit\Framework\TestCase;

final class SqliteHeapLimitAdvisoryTest extends TestCase
{
    private SqliteHeapReading $reading;

    private SqliteHeapLimitAdvisory $subject;

    protected function setUp(): void
    {
        $this->reading = new SqliteHeapReading();
        $this->subject = new SqliteHeapLimitAdvisory($this->reading);
    }

    public function test_it_warns_when_the_recorded_heap_limit_is_below_what_one_connection_needs(): void
    {
        $this->reading->record(new SqliteHeap(
            3_000_000,
            true,
            2_048_000,
        ));

        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::SqliteHeapLimit,
                    [
                        'sqlite_heap_limit' => 3_000_000,
                        'connection_minimum' => 3_358_720,
                    ],
                ),
            ],
            $this->subject->warnings(),
        );
    }

    public function test_it_does_not_warn_when_no_heap_limit_was_recorded(): void
    {
        self::assertSame(
            [],
            $this->subject->warnings(),
        );
    }
}
