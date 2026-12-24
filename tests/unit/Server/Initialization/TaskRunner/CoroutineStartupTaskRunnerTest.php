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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\TaskRunner;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\CoroutineStartupTaskRunner;
use PHPUnit\Framework\TestCase;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class CoroutineStartupTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private CoroutineStartupTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new CoroutineStartupTaskRunner();
    }

    public function test_a_task_runs_inside_a_coroutine(): void
    {
        $coroutine = 0;

        $this->subject->run(static function () use (&$coroutine): void {
            $coroutine = Coroutine::getCid();
        });

        self::assertGreaterThan(
            0,
            $coroutine,
        );
    }

    public function test_the_result_of_a_task_is_returned_to_the_caller(): void
    {
        self::assertSame(
            'result',
            $this->subject->run(static fn(): string => 'result'),
        );
    }

    public function test_a_task_failing_inside_its_coroutine_throws_to_the_caller(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The task failed.');

        $this->subject->run(static function (): void {
            throw new RuntimeException('The task failed.');
        });
    }

    public function test_a_task_run_from_a_coroutine_runs_in_that_coroutine(): void
    {
        $subject = $this->subject;
        $caller = -1;
        $task = -2;

        Coroutine\run(static function () use ($subject, &$caller, &$task): void {
            $caller = Coroutine::getCid();
            $subject->run(static function () use (&$task): void {
                $task = Coroutine::getCid();
            });
        });

        self::assertSame(
            $caller,
            $task,
        );
    }

    public function test_the_result_of_a_task_run_from_a_coroutine_is_returned_to_the_caller(): void
    {
        $subject = $this->subject;
        $result = null;

        Coroutine\run(static function () use ($subject, &$result): void {
            $result = $subject->run(static fn(): string => 'result');
        });

        self::assertSame(
            'result',
            $result,
        );
    }
}
