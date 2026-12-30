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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\SharedConnectionSlots;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use PHPUnit\Framework\TestCase;

final class SharedConnectionSlotsTest extends TestCase
{
    private ProcessCounters $counters;

    protected function setUp(): void
    {
        $this->counters = new ProcessCounters(SharedFile::openForEach(3));
    }

    public function test_the_limit_counts_the_slots_every_worker_holds(): void
    {
        $this->slotsOfWorker(0)->tryAcquire(2);
        $second = $this->slotsOfWorker(1);

        self::assertSame(
            [true, false],
            [$second->tryAcquire(2), $second->tryAcquire(2)],
        );
    }

    public function test_a_refused_slot_is_not_left_counted(): void
    {
        $slots = $this->slotsOfWorker(0);
        $slots->tryAcquire(1);
        $slots->tryAcquire(1);
        $slots->release();

        self::assertTrue($slots->tryAcquire(1));
    }

    public function test_the_slots_of_an_ended_worker_are_free_again(): void
    {
        $this->slotsOfWorker(0)->tryAcquire(1);
        $second = $this->slotsOfWorker(1);
        $isAcquiredBefore = $second->tryAcquire(1);
        $this->counters->clearConnections(0);

        self::assertSame(
            [false, true],
            [$isAcquiredBefore, $second->tryAcquire(1)],
        );
    }

    public function test_a_limit_of_zero_never_refuses(): void
    {
        $slots = $this->slotsOfWorker(0);
        $slots->tryAcquire(0);

        self::assertTrue($slots->tryAcquire(0));
    }

    private function slotsOfWorker(int $worker): SharedConnectionSlots
    {
        $this->counters->claim($worker);

        return new SharedConnectionSlots($this->counters);
    }
}
