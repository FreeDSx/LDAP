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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward;

use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\Config\ReconnectBackoff;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwarder;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwardWorker;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\NodePasswordRotator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FixedReplicationSettings;

final class PasswordPolicyForwardWorkerTest extends TestCase
{
    private PasswordPolicyForwarder&MockObject $forwarder;

    private NodePasswordRotator&MockObject $rotator;

    private StoppableSleeperInterface&MockObject $pollSleeper;

    private StoppableSleeperInterface&MockObject $backoffSleeper;

    /**
     * @var list<float>
     */
    private array $slept;

    private PasswordPolicyForwardWorker $subject;

    private RecordingLogger $eventLog;

    protected function setUp(): void
    {
        $this->forwarder = $this->createMock(PasswordPolicyForwarder::class);
        $this->slept = [];
        $this->eventLog = new RecordingLogger();

        // Stop after each sleep so run() executes exactly one loop iteration per test.
        $recordAndStop = function (float $seconds): void {
            $this->slept[] = $seconds;
            $this->subject->stop();
        };
        $this->pollSleeper = $this->createMock(StoppableSleeperInterface::class);
        $this->pollSleeper->method('sleep')
            ->willReturnCallback($recordAndStop);
        $this->backoffSleeper = $this->createMock(StoppableSleeperInterface::class);
        $this->backoffSleeper->method('sleep')
            ->willReturnCallback($recordAndStop);

        $this->rotator = $this->createMock(NodePasswordRotator::class);
        $this->subject = new PasswordPolicyForwardWorker(
            $this->forwarder,
            $this->rotator,
            $this->pollSleeper,
            new BackoffSleeper(
                new ReconnectBackoff(),
                $this->backoffSleeper,
            ),
            new FixedReplicationSettings(new ReplicationSettings(forwardInterval: 0.25)),
            events: new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_run_drains_then_sleeps_the_forward_interval_in_force(): void
    {
        $this->forwarder
            ->expects(self::once())
            ->method('forwardOnce')
            ->willReturn(1);

        $this->subject->run();

        self::assertSame(
            [0.25],
            $this->slept,
        );
    }

    #[DataProvider('rotationProvider')]
    public function test_only_a_tried_rotation_drops_the_forward_session(
        bool $tried,
        int $disconnects,
    ): void {
        $this->rotator
            ->method('rotateIfRequested')
            ->willReturn($tried);
        $this->forwarder
            ->expects(self::exactly($disconnects))
            ->method('disconnect');
        $this->forwarder
            ->expects(self::once())
            ->method('forwardOnce');

        $this->subject->run();
    }

    /**
     * @return iterable<string, array{bool, int}>
     */
    public static function rotationProvider(): iterable
    {
        yield 'tried' => [
            true,
            1,
        ];
        yield 'not tried' => [
            false,
            0,
        ];
    }

    public function test_a_stop_during_a_rotation_does_not_begin_another_drain(): void
    {
        $this->rotator
            ->method('rotateIfRequested')
            ->willReturnCallback(function (): bool {
                $this->subject->stop();

                return true;
            });
        $this->forwarder
            ->expects(self::never())
            ->method('forwardOnce');

        $this->subject->run();
    }

    public function test_a_forward_broken_off_by_a_stop_is_not_reported_as_a_failure(): void
    {
        $this->forwarder
            ->method('forwardOnce')
            ->willReturnCallback(function (): never {
                $this->subject->stop();

                throw new ForwardStateException('The connection was closed.');
            });
        $this->forwarder
            ->expects(self::once())
            ->method('close');

        $this->subject->run();

        self::assertSame(
            [],
            $this->eventLog->events(),
        );
        self::assertSame(
            [],
            $this->slept,
        );
    }

    public function test_run_backs_off_on_a_delivery_failure(): void
    {
        $this->forwarder
            ->method('forwardOnce')
            ->willThrowException(new ForwardStateException('primary is unreachable'));

        $this->subject->run();

        self::assertSame(
            [1.0],
            $this->slept,
        );
    }

    public function test_a_delivery_failure_is_recorded_with_its_cause_and_backoff(): void
    {
        $this->forwarder
            ->method('forwardOnce')
            ->willThrowException(new ForwardStateException('primary is unreachable'));

        $this->subject->run();

        self::assertSame(
            [1.0],
            $this->eventLog->valuesOf(
                ServerEvent::ReplicaForwardFailed,
                EventContext::BACKOFF_SECONDS,
            ),
        );
        self::assertSame(
            [ForwardStateException::class],
            $this->eventLog->valuesOf(
                ServerEvent::ReplicaForwardFailed,
                EventContext::EXCEPTION_CLASS,
            ),
        );
    }

    public function test_each_drain_sleeps_the_forward_interval_in_force_at_the_time(): void
    {
        $settings = new FixedReplicationSettings(new ReplicationSettings(forwardInterval: 0.25));
        $slept = [];
        $sleeper = $this->createMock(StoppableSleeperInterface::class);
        $sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$slept, $settings): void {
                $slept[] = $seconds;
                $settings->settings = new ReplicationSettings(forwardInterval: 0.75);

                if (count($slept) === 2) {
                    $this->subject->stop();
                }
            });
        $this->subject = new PasswordPolicyForwardWorker(
            $this->forwarder,
            $this->rotator,
            $sleeper,
            new BackoffSleeper(
                new ReconnectBackoff(),
                $this->backoffSleeper,
            ),
            $settings,
        );

        $this->subject->run();

        self::assertSame(
            [
                0.25,
                0.75,
            ],
            $slept,
        );
    }

    public function test_stopping_wakes_its_poll_sleep(): void
    {
        $this->pollSleeper->expects(self::once())
            ->method('stop');

        $this->subject->stop();
    }

    public function test_stopping_wakes_its_backoff_wait(): void
    {
        $this->backoffSleeper->expects(self::once())
            ->method('stop');

        $this->subject->stop();
    }

    public function test_stopping_breaks_off_a_rotation(): void
    {
        $this->rotator->expects(self::once())
            ->method('close');

        $this->subject->stop();
    }
}
