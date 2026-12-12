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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\WorkerStarts;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class WorkerStartsTest extends TestCase
{
    use RequiresExtensionsTrait;

    private WorkerStarts $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new WorkerStarts(2);
    }

    public function test_a_slot_that_never_started_a_worker_holds_zero(): void
    {
        self::assertSame(
            [0, 0],
            [$this->subject->lastStartedAt(1), $this->subject->earlyEnds(1)],
        );
    }

    public function test_a_recorded_start_is_kept_for_its_slot_alone(): void
    {
        $this->subject->record(
            1,
            1_700_000_000_000,
            3,
        );

        self::assertSame(
            [0, 0, 1_700_000_000_000, 3],
            [
                $this->subject->lastStartedAt(0),
                $this->subject->earlyEnds(0),
                $this->subject->lastStartedAt(1),
                $this->subject->earlyEnds(1),
            ],
        );
    }

    public function test_an_unknown_worker_is_refused(): void
    {
        $this->expectException(RuntimeException::class);

        $this->subject->record(
            2,
            1,
            0,
        );
    }
}
