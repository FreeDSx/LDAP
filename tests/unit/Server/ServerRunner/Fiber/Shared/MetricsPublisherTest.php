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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Metrics\Observation\JournalObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\MetricsPublisher;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\RecordingSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\TaskMemoryTrait;

final class MetricsPublisherTest extends TestCase
{
    use TaskMemoryTrait;

    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private RecordingSleeper $sleeper;

    private SharedFileMetricsStore $otherProcess;

    private MetricsPublisher $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($this->loop);
        $this->sleeper = new RecordingSleeper();

        $files = SharedFile::openForEach(2);
        $this->otherProcess = new SharedFileMetricsStore(new SharedTexts($files));
        $store = new SharedFileMetricsStore(new SharedTexts($files));
        $store->claim(0);
        $this->subject = new MetricsPublisher(
            new StoredMetricsRecorder($store),
            $store,
            $this->tasks,
            $this->sleeper,
        );
    }

    public function test_what_is_recorded_during_the_delay_is_published_together(): void
    {
        $published = [];
        $this->tasks->runLoop(function () use (&$published): void {
            $this->subject->record(JournalObservation::PruneSucceeded);
            $this->subject->record(JournalObservation::PruneSucceeded);
            $published[] = $this->publishedPrunes();
            $this->loop->sleep(0.0);
            $published[] = $this->publishedPrunes();
            $this->subject->record(JournalObservation::PruneSucceeded);
            $this->loop->sleep(0.0);
            $published[] = $this->publishedPrunes();
        });

        self::assertSame(
            [
                [0, 2, 3],
                [0.1, 0.1],
            ],
            [
                $published,
                $this->sleeper->durations,
            ],
        );
    }

    public function test_without_memory_for_a_delay_every_value_is_published_at_once(): void
    {
        $published = [];
        $this->tasks->runLoop(function () use (&$published): void {
            self::withoutMemoryForTasks(function () use (&$published): void {
                $this->subject->record(JournalObservation::PruneSucceeded);
                $published[] = $this->publishedPrunes();
                $this->subject->record(JournalObservation::PruneSucceeded);
                $published[] = $this->publishedPrunes();
            });
            $this->subject->record(JournalObservation::PruneSucceeded);
            $this->loop->sleep(0.0);
            $published[] = $this->publishedPrunes();
        });

        self::assertSame(
            [1, 2, 3],
            $published,
        );
    }

    public function test_the_last_values_are_published_as_the_process_ends(): void
    {
        $this->subject->record(JournalObservation::PruneSucceeded);
        $this->tasks->runLoop(static function (): void {});

        self::assertSame(
            1,
            $this->publishedPrunes(),
        );
    }

    private function publishedPrunes(): int
    {
        return (new StoredMetricsRecorder($this->otherProcess))
            ->snapshot()
            ->journal
            ->pruneSuccesses;
    }
}
