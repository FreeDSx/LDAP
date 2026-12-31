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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Pcntl;

use FreeDSx\Ldap\Server\ServerRunner\Pcntl\ConnectionChildren;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use PHPUnit\Framework\TestCase;

final class ConnectionChildrenTest extends TestCase
{
    private const SIGNAL = 10;

    private ConnectionChildren $subject;

    protected function setUp(): void
    {
        $this->subject = new ConnectionChildren();
    }

    public function test_a_fork_forgets_the_children_it_inherited(): void
    {
        $this->subject->add(
            new ChildProcess(1),
            'current',
        );

        $this->subject->releaseInherited();

        self::assertCount(
            0,
            $this->subject,
        );
    }

    public function test_only_the_children_started_with_another_schema_are_told_of_a_new_one_and_only_once(): void
    {
        $outdated = $this->createMock(ChildProcess::class);
        $outdated
            ->expects(self::once())
            ->method('signal')
            ->with(self::SIGNAL);
        $current = $this->createMock(ChildProcess::class);
        $current
            ->expects(self::never())
            ->method('signal');
        $this->subject->add(
            $outdated,
            'earlier',
        );
        $this->subject->add(
            $current,
            'current',
        );

        $this->subject->signalOutdated(
            'current',
            self::SIGNAL,
        );
        $this->subject->signalOutdated(
            'current',
            self::SIGNAL,
        );
    }
}
