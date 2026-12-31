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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Worker;

use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\SharedReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerConfiguration;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class WorkerConfigurationTest extends TestCase
{
    private ConfigReloaderInterface&MockObject $reloader;

    private ServerOptions $startupOptions;

    private ServerOptions $reloadedOptions;

    /**
     * @var non-empty-list<SharedFile>
     */
    private array $files;

    private SharedReloadRounds $pool;

    private RecordingLogger $eventLog;

    private WorkerConfiguration $subject;

    private WorkerConfiguration $sibling;

    private bool $subjectFails = false;

    private bool $siblingFails = false;

    protected function setUp(): void
    {
        $this->reloader = $this->createMock(ConfigReloaderInterface::class);
        $this->reloader
            ->method('reload')
            ->willReturnCallback(fn(): ServerOptions => $this->subjectFails
                ? throw new RuntimeException('invalid')
                : $this->reloadedOptions);
        $siblingReloader = $this->createMock(ConfigReloaderInterface::class);
        $siblingReloader
            ->method('reload')
            ->willReturnCallback(fn(): ServerOptions => $this->siblingFails
                ? throw new RuntimeException('invalid')
                : TestServerOptions::defaults()->setConfigReloader($siblingReloader));

        $this->eventLog = new RecordingLogger();
        $this->startupOptions = TestServerOptions::defaults()
            ->setConfigReloader($this->reloader)
            ->setLogger($this->eventLog);
        $this->reloadedOptions = TestServerOptions::defaults()->setConfigReloader($this->reloader);
        $this->files = SharedFile::openForEach(4);
        $this->pool = new SharedReloadRounds(new ProcessCounters($this->files));
        $this->subject = $this->workerReloadingWith(
            0,
            $this->startupOptions,
        );
        $this->sibling = $this->workerReloadingWith(
            1,
            TestServerOptions::defaults()->setConfigReloader($siblingReloader),
        );
    }

    public function test_the_startup_configuration_is_served_when_no_reload_has_happened(): void
    {
        $this->reloader
            ->expects(self::never())
            ->method('reload');

        $this->subject->adoptOnStart([]);

        self::assertSame(
            [$this->startupOptions, true],
            [$this->subject->options(), $this->subject->isCurrent()],
        );
    }

    public function test_a_reload_since_startup_is_adopted_on_start(): void
    {
        $this->siblingAppliesARound();

        $this->subject->adoptOnStart([]);

        self::assertSame(
            [$this->reloadedOptions, true],
            [$this->subject->options(), $this->subject->isCurrent()],
        );
    }

    public function test_a_reload_that_cannot_be_adopted_on_start_leaves_the_worker_behind(): void
    {
        $this->siblingAppliesARound();
        $this->subjectFails = true;

        $this->subject->adoptOnStart([]);

        self::assertSame(
            [$this->startupOptions, true, false, ['restarted']],
            [
                $this->subject->options(),
                $this->subject->isBehind(),
                $this->subject->isCurrent(),
                $this->eventLog->valuesOf(
                    ServerEvent::ReloadNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_a_worker_starting_while_a_round_is_open_adopts_it_on_start(): void
    {
        $this->sibling->adoptOnStart([]);
        $this->pool->request();

        $this->subject->adoptOnStart([]);

        self::assertSame(
            $this->reloadedOptions,
            $this->subject->options(),
        );
    }

    public function test_a_request_made_after_a_worker_read_on_start_reaches_that_worker_again(): void
    {
        $this->sibling->adoptOnStart([]);
        $this->pool->request();
        $this->subject->adoptOnStart([]);

        $this->pool->request();

        self::assertTrue($this->subject->catchUp([]));
    }

    public function test_a_worker_failing_on_start_a_round_no_worker_applied_keeps_its_startup_configuration(): void
    {
        $this->sibling->adoptOnStart([]);
        $this->pool->request();
        $this->subjectFails = true;

        $this->subject->adoptOnStart([]);

        self::assertSame(
            [$this->startupOptions, true, []],
            [
                $this->subject->options(),
                $this->subject->isCurrent(),
                $this->eventLog->valuesOf(
                    ServerEvent::ReloadNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_a_worker_failing_on_start_a_round_another_started_with_is_not_current(): void
    {
        $this->pool->request();
        $this->sibling->adoptOnStart([]);
        $this->subjectFails = true;

        $this->subject->adoptOnStart([]);

        self::assertSame(
            [false, ['restarted']],
            [
                $this->subject->isCurrent(),
                $this->eventLog->valuesOf(
                    ServerEvent::ReloadNotAdopted,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_a_worker_failing_on_start_a_round_another_then_applies_falls_behind(): void
    {
        $this->sibling->adoptOnStart([]);
        $this->pool->request();
        $this->subjectFails = true;
        $this->subject->adoptOnStart([]);

        $this->sibling->catchUp([]);

        self::assertSame(
            [true, false],
            [$this->subject->isBehind(), $this->subject->isCurrent()],
        );
    }

    public function test_a_worker_without_a_config_reloader_reads_nothing_on_start(): void
    {
        $eventLog = new RecordingLogger();
        $worker = $this->workerReloadingWith(
            2,
            TestServerOptions::defaults()->setLogger($eventLog),
        );
        $this->sibling->adoptOnStart([]);
        $this->pool->request();

        $worker->adoptOnStart([]);

        self::assertSame(
            [[], true],
            [$eventLog->events(), $worker->isCurrent()],
        );
    }

    public function test_adopting_a_reload_on_start_applies_no_round(): void
    {
        $this->siblingAppliesARound();
        $this->pool->request();

        $this->subject->adoptOnStart([]);

        self::assertSame(
            1,
            $this->pool->applied(),
        );
    }

    public function test_a_round_one_worker_asks_for_is_followed_by_another(): void
    {
        $this->startBoth();
        $this->subject->requestReload();

        self::assertTrue($this->sibling->catchUp([]));
    }

    public function test_a_worker_has_a_round_to_follow_only_once_another_asks_for_one(): void
    {
        $this->startBoth();
        $before = $this->subject->hasRoundToFollow();
        $this->sibling->requestReload();

        self::assertSame(
            [false, true],
            [$before, $this->subject->hasRoundToFollow()],
        );
    }

    public function test_catching_up_without_a_new_round_does_nothing(): void
    {
        $this->startBoth();
        $this->reloader
            ->expects(self::never())
            ->method('reload');

        self::assertFalse($this->subject->catchUp([]));
    }

    public function test_a_request_from_a_worker_that_has_not_caught_up_joins_the_open_round(): void
    {
        $this->startBoth();
        $this->subject->requestReload();
        $this->sibling->requestReload();

        self::assertSame(
            1,
            $this->pool->requested(),
        );
    }

    public function test_a_request_made_after_a_worker_read_the_open_round_reaches_that_worker_again(): void
    {
        $this->startBoth();
        $this->pool->request();
        $this->subject->catchUp([]);

        $this->pool->request();

        self::assertTrue($this->subject->catchUp([]));
    }

    public function test_a_failed_reload_keeps_the_current_configuration(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->pool->request();

        self::assertFalse($this->subject->catchUp([]));
        self::assertSame(
            $this->startupOptions,
            $this->subject->options(),
        );
    }

    public function test_a_worker_whose_reload_fails_while_another_applies_it_is_behind(): void
    {
        $this->startBoth();
        $this->subjectFails = true;

        $this->playRound();

        self::assertTrue($this->subject->isBehind());
        self::assertFalse($this->sibling->isBehind());
    }

    public function test_a_worker_whose_reload_fails_first_falls_behind_once_another_applies_it(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->pool->request();
        $this->subject->catchUp([]);

        self::assertFalse($this->subject->isBehind());

        $this->sibling->catchUp([]);

        self::assertTrue($this->subject->isBehind());
    }

    public function test_no_worker_is_behind_when_every_reload_fails(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->siblingFails = true;

        $this->playRound();

        self::assertFalse($this->subject->isBehind());
        self::assertFalse($this->sibling->isBehind());
    }

    public function test_a_worker_that_has_not_tried_a_round_is_not_behind(): void
    {
        $this->startBoth();
        $this->pool->request();
        $this->sibling->catchUp([]);

        self::assertFalse($this->subject->isBehind());
    }

    public function test_a_worker_behind_stays_behind_through_a_round_every_worker_fails(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->playRound();
        $this->siblingFails = true;

        $this->playRound();

        self::assertTrue($this->subject->isBehind());
    }

    public function test_a_worker_behind_is_current_once_it_applies_a_later_round(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->playRound();
        $this->subjectFails = false;

        $this->playRound();

        self::assertSame(
            [false, true],
            [$this->subject->isBehind(), $this->subject->isCurrent()],
        );
    }

    public function test_a_worker_behind_is_not_current_while_another_applies_a_round_it_has_not_tried(): void
    {
        $this->startBoth();
        $this->subjectFails = true;
        $this->playRound();

        $this->pool->request();
        $this->sibling->catchUp([]);

        self::assertSame(
            [false, false],
            [$this->subject->isBehind(), $this->subject->isCurrent()],
        );
    }

    private function startBoth(): void
    {
        $this->subject->adoptOnStart([]);
        $this->sibling->adoptOnStart([]);
    }

    /**
     * The pool asks for a round and both workers try it, the subject first.
     */
    private function playRound(): void
    {
        $this->pool->request();
        $this->subject->catchUp([]);
        $this->sibling->catchUp([]);
    }

    private function siblingAppliesARound(): void
    {
        $this->sibling->adoptOnStart([]);
        $this->pool->request();
        $this->sibling->catchUp([]);
    }

    private function workerReloadingWith(
        int $workerId,
        ServerOptions $options,
    ): WorkerConfiguration {
        $factory = $this->createMock(ServerProtocolFactoryInterface::class);
        $counters = new ProcessCounters($this->files);
        $counters->claim($workerId);

        return new WorkerConfiguration(
            new RunnerConfiguration(
                $options,
                $factory,
                static fn(): ServerProtocolFactoryInterface => $factory,
            ),
            new SharedReloadRounds($counters),
        );
    }
}
