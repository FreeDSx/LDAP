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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization;

use Closure;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparation;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use PHPUnit\Framework\TestCase;

final class DirectoryPreparationTest extends TestCase
{
    /**
     * @var list<string>
     */
    private array $steps = [];

    private bool $refuseWrites = false;

    private DirectoryPreparation $subject;

    protected function setUp(): void
    {
        $this->subject = new DirectoryPreparation(
            [$this->requirement('requirement')],
            [$this->requirement('write requirement')],
            [$this->initializer('write precondition')],
            [$this->initializer('server content')],
            [$this->requirement('reload requirement')],
            $this->runner(),
        );
    }

    public function test_preparing_to_read_checks_only_what_any_use_needs(): void
    {
        $this->subject->prepareToRead();

        self::assertSame(
            ['requirement'],
            $this->steps,
        );
    }

    public function test_preparing_to_write_checks_everything_then_readies_the_storage(): void
    {
        $this->subject->prepareToWrite();

        self::assertSame(
            [
                'requirement',
                'write requirement',
                'runner',
                'write precondition',
                'runner end',
            ],
            $this->steps,
        );
    }

    public function test_preparing_to_write_again_does_nothing_more(): void
    {
        $this->subject->prepareToWrite();
        $this->steps = [];

        $this->subject->prepareToWrite();

        self::assertSame(
            [],
            $this->steps,
        );
    }

    public function test_a_refused_write_readies_nothing_and_is_checked_again_next_time(): void
    {
        $this->refuseWrites = true;

        try {
            $this->subject->prepareToWrite();
            self::fail('The write should have been refused.');
        } catch (RuntimeException) {
        }
        $this->refuseWrites = false;
        $this->subject->prepareToWrite();

        self::assertSame(
            [
                'requirement',
                'write requirement',
                'requirement',
                'write requirement',
                'runner',
                'write precondition',
                'runner end',
            ],
            $this->steps,
        );
    }

    public function test_preparing_to_serve_readies_the_storage_before_building_the_servers_own_content(): void
    {
        $this->subject->prepareToServe();

        self::assertSame(
            [
                'requirement',
                'write requirement',
                'runner',
                'write precondition',
                'runner end',
                'runner',
                'server content',
                'runner end',
            ],
            $this->steps,
        );
    }

    public function test_preparing_to_serve_after_a_write_builds_only_the_servers_own_content(): void
    {
        $this->subject->prepareToWrite();
        $this->steps = [];

        $this->subject->prepareToServe();

        self::assertSame(
            [
                'runner',
                'server content',
                'runner end',
            ],
            $this->steps,
        );
    }

    public function test_preparing_to_reload_checks_everything_and_builds_nothing(): void
    {
        $this->subject->prepareToReload();

        self::assertSame(
            [
                'requirement',
                'write requirement',
                'reload requirement',
            ],
            $this->steps,
        );
    }

    private function requirement(string $name): RequirementInterface
    {
        $requirement = $this->createStub(RequirementInterface::class);
        $requirement
            ->method('assertMet')
            ->willReturnCallback(function () use ($name): void {
                $this->steps[] = $name;

                if ($this->refuseWrites && $name === 'write requirement') {
                    throw new RuntimeException('The write is refused.');
                }
            });

        return $requirement;
    }

    private function initializer(string $name): DirectoryInitializerInterface
    {
        $initializer = $this->createStub(DirectoryInitializerInterface::class);
        $initializer
            ->method('initialize')
            ->willReturnCallback(function () use ($name): void {
                $this->steps[] = $name;
            });

        return $initializer;
    }

    private function runner(): StartupTaskRunnerInterface
    {
        $runner = $this->createStub(StartupTaskRunnerInterface::class);
        $runner
            ->method('run')
            ->willReturnCallback(function (Closure $task): void {
                $this->steps[] = 'runner';
                $task();
                $this->steps[] = 'runner end';
            });

        return $runner;
    }
}
