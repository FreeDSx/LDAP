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
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadStep;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use PHPUnit\Framework\TestCase;

final class ReloadRoundsTest extends TestCase
{
    private const POOL = 2;

    private ProcessCounters $counters;

    private ReloadRounds $subject;

    protected function setUp(): void
    {
        $this->counters = new ProcessCounters(SharedFile::openForEach(self::POOL + 1));
        $this->subject = new ReloadRounds($this->counters);
    }

    public function test_a_request_joins_a_round_no_worker_has_begun(): void
    {
        $this->subject->request();
        $this->subject->request();

        self::assertSame(
            1,
            $this->subject->newest(ReloadStep::Requested),
        );
    }

    public function test_a_request_opens_the_next_round_once_a_worker_has_begun_the_newest(): void
    {
        $this->subject->request();
        $this->counters->claim(1);
        $this->subject->record(
            ReloadStep::Begun,
            1,
        );
        $this->counters->claim(self::POOL);
        $this->subject->request();

        self::assertSame(
            2,
            $this->subject->newest(ReloadStep::Requested),
        );
    }

    public function test_the_applied_round_is_the_newest_of_any_worker(): void
    {
        $this->counters->claim(0);
        $this->subject->record(
            ReloadStep::Applied,
            2,
        );
        $this->counters->claim(1);
        $this->subject->record(
            ReloadStep::Applied,
            1,
        );

        self::assertSame(
            2,
            $this->subject->newest(ReloadStep::Applied),
        );
    }
}
