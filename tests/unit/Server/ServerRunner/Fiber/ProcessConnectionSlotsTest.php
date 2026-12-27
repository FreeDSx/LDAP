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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\ProcessConnectionSlots;
use PHPUnit\Framework\TestCase;

final class ProcessConnectionSlotsTest extends TestCase
{
    private ProcessConnectionSlots $subject;

    protected function setUp(): void
    {
        $this->subject = new ProcessConnectionSlots();
    }

    public function test_a_slot_is_refused_at_the_limit_until_another_is_released(): void
    {
        $taken = [
            $this->subject->tryAcquire(2),
            $this->subject->tryAcquire(2),
            $this->subject->tryAcquire(2),
        ];
        $this->subject->release();

        self::assertSame(
            [[true, true, false], true],
            [$taken, $this->subject->tryAcquire(2)],
        );
    }

    public function test_a_limit_of_zero_is_no_limit(): void
    {
        $this->subject->tryAcquire(1);

        self::assertTrue($this->subject->tryAcquire(0));
    }
}
