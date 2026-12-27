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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\TaskSpawner;

use FreeDSx\Ldap\Server\System\Process\TaskSpawner\CoroutineTaskSpawner;
use PHPUnit\Framework\TestCase;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

final class CoroutineTaskSpawnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    protected function setUp(): void
    {
        $this->requireSwoole();
    }

    public function test_a_task_that_waits_holds_up_neither_its_spawner_nor_another_task(): void
    {
        $subject = new CoroutineTaskSpawner();
        $log = new CallLog();

        Coroutine\run(static function () use ($subject, $log): void {
            $subject->spawn(static function () use ($log): void {
                Coroutine::sleep(0.01);
                $log->record('waiting task');
            });
            $subject->spawn(static function () use ($log): void {
                $log->record('other task');
            });
            $log->record('spawner');
        });

        self::assertSame(
            ['other task', 'spawner', 'waiting task'],
            $log->entries,
        );
    }
}
