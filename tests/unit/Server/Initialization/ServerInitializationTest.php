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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\StartRefusedReason;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

final class ServerInitializationTest extends TestCase
{
    private RequirementInterface&MockObject $requirement;

    private RequirementInterface&MockObject $startupRequirement;

    private AdvisoryInterface&MockObject $advisory;

    private AdvisoryInterface&MockObject $servedAdvisory;

    private DirectoryPreparationInterface&MockObject $directory;

    private RequirementInterface&MockObject $memoryHeadroom;

    private ServerMemory&MockObject $memory;

    private RecordingLogger $logger;

    private ServerInitialization $subject;

    protected function setUp(): void
    {
        $this->requirement = $this->createMock(RequirementInterface::class);
        $this->startupRequirement = $this->createMock(RequirementInterface::class);
        $this->advisory = $this->createMock(AdvisoryInterface::class);
        $this->servedAdvisory = $this->createMock(AdvisoryInterface::class);
        $this->directory = $this->createMock(DirectoryPreparationInterface::class);
        $this->memoryHeadroom = $this->createMock(RequirementInterface::class);
        $this->memory = $this->createMock(ServerMemory::class);
        $this->logger = new RecordingLogger();

        $checks = new ConfigurationChecks(
            [$this->requirement],
            [$this->advisory],
            [$this->servedAdvisory],
        );
        $this->subject = new ServerInitialization(
            $checks->merge(new ConfigurationChecks(startupRequirements: [$this->startupRequirement])),
            $this->directory,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
            $this->memory,
            $this->memoryHeadroom,
        );
    }

    public function test_starting_prepares_the_directory_to_serve_once_the_requirements_are_met(): void
    {
        $this->requirement
            ->expects(self::once())
            ->method('assertMet');
        $this->directory
            ->expects(self::once())
            ->method('prepareToServe');

        $this->subject->start();
    }

    public function test_a_requirement_not_met_refuses_the_start_before_the_directory_is_prepared(): void
    {
        $this->requirement
            ->method('assertMet')
            ->willThrowException(new RuntimeException('The configuration is refused.'));
        $this->directory
            ->expects(self::never())
            ->method('prepareToServe');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The configuration is refused.');

        $this->subject->start();
    }

    public function test_a_directory_that_cannot_be_prepared_refuses_the_start_before_any_warning_is_recorded(): void
    {
        $this->directory
            ->method('prepareToServe')
            ->willThrowException(new RuntimeException('The directory is refused.'));
        $this->advisory
            ->expects(self::never())
            ->method('warnings');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The directory is refused.');

        $this->subject->start();
    }

    public function test_starting_records_each_warning(): void
    {
        $this->advisory
            ->method('warnings')
            ->willReturn([
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::OpenFileLimit,
                    ['open_file_limit' => 256],
                ),
            ]);

        $this->subject->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    [
                        EventContext::REASON => ConcurrencyLimitReason::OpenFileLimit->value,
                        'open_file_limit' => 256,
                        EventContext::EVENT => ServerEvent::ConcurrencyLimited->value,
                    ],
                ],
            ],
            array_map(
                static fn(array $record): array => [
                    $record['level'],
                    $record['context'],
                ],
                $this->logger->records,
            ),
        );
    }

    public function test_starting_leaves_the_warnings_about_the_served_configuration_to_its_adoption(): void
    {
        $this->servedAdvisory
            ->expects(self::never())
            ->method('warnings');

        $this->subject->start();
    }

    public function test_adopting_a_configuration_records_only_the_warnings_about_the_served_configuration(): void
    {
        $this->advisory
            ->expects(self::never())
            ->method('warnings');
        $this->servedAdvisory
            ->method('warnings')
            ->willReturn([InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::OpenFileLimit,
                ['open_file_limit' => 256],
            )]);

        $this->subject->adopt();

        self::assertSame(
            [ServerEvent::ConcurrencyLimited->value],
            array_map(
                static fn(array $record): mixed => $record['context'][EventContext::EVENT] ?? null,
                $this->logger->records,
            ),
        );
    }

    public function test_a_reload_checks_both_parts_of_the_configuration_without_preparing_the_directory(): void
    {
        $this->requirement
            ->expects(self::once())
            ->method('assertMet');
        $this->directory
            ->expects(self::once())
            ->method('prepareToReload');
        foreach (['prepareToRead', 'prepareToWrite', 'prepareToServe'] as $preparation) {
            $this->directory
                ->expects(self::never())
                ->method($preparation);
        }
        $this->advisory
            ->expects(self::never())
            ->method('warnings');

        $this->subject->reload();
    }

    public function test_a_startup_requirement_is_checked_at_the_start_and_not_on_a_reload(): void
    {
        $this->startupRequirement
            ->expects(self::once())
            ->method('assertMet');

        $this->subject->start();
        $this->subject->reload();
    }

    public function test_a_requirement_not_met_refuses_the_reload(): void
    {
        $this->requirement
            ->method('assertMet')
            ->willThrowException(new RuntimeException('The configuration is refused.'));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The configuration is refused.');

        $this->subject->reload();
    }

    public function test_starting_limits_the_memory_before_the_directory_is_prepared_and_records_the_baseline_after(): void
    {
        $steps = [];
        $this->memory
            ->method('limitProcess')
            ->willReturnCallback(function () use (&$steps): void {
                $steps[] = 'limit';
            });
        $this->directory
            ->method('prepareToServe')
            ->willReturnCallback(function () use (&$steps): void {
                $steps[] = 'prepare';
            });
        $this->memory
            ->method('recordBaseline')
            ->willReturnCallback(function () use (&$steps): void {
                $steps[] = 'baseline';
            });

        $this->subject->start();

        self::assertSame(
            [
                'limit',
                'prepare',
                'baseline',
            ],
            $steps,
        );
    }

    public function test_starting_limits_the_stacks_of_fibers(): void
    {
        $this->memory
            ->expects(self::once())
            ->method('limitFiberStacks');

        $this->subject->start();
    }

    public function test_starting_leaves_the_arguments_of_calls_out_of_exception_traces(): void
    {
        $this->memory
            ->expects(self::once())
            ->method('omitTraceArguments');

        $this->subject->start();
    }

    public function test_exception_traces_that_hold_requests_refuse_the_start_before_the_directory_is_prepared(): void
    {
        $this->memory
            ->method('omitTraceArguments')
            ->willThrowException(new RuntimeException('The trace setting is refused.'));
        $this->directory
            ->expects(self::never())
            ->method('prepareToServe');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The trace setting is refused.');

        $this->subject->start();
    }

    public function test_a_memory_limit_already_exceeded_refuses_the_start_before_the_directory_is_prepared(): void
    {
        $this->memory
            ->method('limitProcess')
            ->willThrowException(new RuntimeException('The server memory limit is refused.'));
        $this->directory
            ->expects(self::never())
            ->method('prepareToServe');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The server memory limit is refused.');

        $this->subject->start();
    }

    public function test_a_reload_leaves_the_memory_limit_as_it_was_at_startup(): void
    {
        $this->memory
            ->expects(self::never())
            ->method('limitProcess');

        $this->subject->reload();
    }

    public function test_memory_headroom_not_met_refuses_the_start_once_the_directory_is_prepared(): void
    {
        $this->directory
            ->expects(self::once())
            ->method('prepareToServe');
        $this->memoryHeadroom
            ->method('assertMet')
            ->willThrowException(new RuntimeException('The memory limit is refused.'));
        $this->advisory
            ->expects(self::never())
            ->method('warnings');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The memory limit is refused.');

        $this->subject->start();
    }

    public function test_a_directory_refusing_to_be_prepared_is_recorded_as_a_refused_start(): void
    {
        $this->directory
            ->method('prepareToServe')
            ->willThrowException(new RuntimeException('The directory is refused.'));

        try {
            $this->subject->start();
        } catch (RuntimeException) {
        }

        self::assertSame(
            [ServerEvent::StartRefused->value],
            array_map(
                static fn(array $record): mixed => $record['context'][EventContext::EVENT] ?? null,
                $this->logger->records,
            ),
        );
    }

    public function test_a_refused_start_is_recorded_with_its_cause(): void
    {
        $this->requirement
            ->method('assertMet')
            ->willThrowException(new RuntimeException('The configuration is refused.'));

        try {
            $this->subject->start();
        } catch (RuntimeException) {
        }

        self::assertSame(
            [
                [
                    LogLevel::ERROR,
                    ServerEvent::StartRefused->value,
                    StartRefusedReason::Configuration->value,
                    'The configuration is refused.',
                ],
            ],
            array_map(
                static fn(array $record): array => [
                    $record['level'],
                    $record['context'][EventContext::EVENT] ?? null,
                    $record['context'][EventContext::REASON] ?? null,
                    $record['context'][EventContext::EXCEPTION_MESSAGE] ?? null,
                ],
                $this->logger->records,
            ),
        );
    }

    public function test_a_reload_checks_the_memory_headroom(): void
    {
        $this->memoryHeadroom
            ->expects(self::once())
            ->method('assertMet');

        $this->subject->reload();
    }
}
