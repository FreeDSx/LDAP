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

namespace FreeDSx\Ldap\Server\Initialization;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\StartRefusedReason;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use Throwable;

/**
 * Prepares the server to start with its configuration, or to adopt a reloaded one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerInitialization
{
    public function __construct(
        private ConfigurationChecks $checks,
        private DirectoryPreparationInterface $directory,
        private EventLogger $events,
        private ServerMemory $memory,
        private RequirementInterface $memoryHeadroom,
    ) {}

    /**
     * Refuses a configuration the server cannot run with, prepares the directory, then records what it should warn about.
     *
     * @throws RuntimeException
     * @throws InvalidArgumentException when a stored setting cannot be read
     */
    public function start(): void
    {
        try {
            self::assertMet($this->checks->requirements());
            self::assertMet($this->checks->startupRequirements());
            $this->limitMemory();
            $this->directory->prepareToServe();
            $this->memory->recordBaseline();
            $this->memoryHeadroom->assertMet();
        } catch (RuntimeException|InvalidArgumentException $e) {
            self::recordRefusal(
                $this->events,
                $e,
            );

            throw $e;
        }
        $this->record($this->checks->startupAdvisories());
    }

    /**
     * Readies only this process, for a worker of a server that has started.
     */
    public function startWorker(): void
    {
        $this->limitMemory();
        $this->memory->recordBaseline();
    }

    /**
     * Records that the configuration kept the server from starting.
     */
    public static function recordRefusal(
        EventLogger $events,
        Throwable $cause,
    ): void {
        $events->record(
            ServerEvent::StartRefused,
            [EventContext::REASON => StartRefusedReason::Configuration->value],
            cause: $cause,
        );
    }

    /**
     * Records what the configuration about to be served should warn about, at startup and on each reload.
     */
    public function adopt(): void
    {
        $this->record($this->checks->servedAdvisories());
    }

    /**
     * Refuses a reloaded configuration the server cannot switch to.
     *
     * @throws RuntimeException
     */
    public function reload(): void
    {
        self::assertMet($this->checks->requirements());
        $this->directory->prepareToReload();
        $this->memoryHeadroom->assertMet();
    }

    private function limitMemory(): void
    {
        $this->memory->omitTraceArguments();
        $this->memory->limitProcess();
        $this->memory->limitFiberStacks();
    }

    /**
     * @param list<RequirementInterface> $requirements
     * @throws RuntimeException
     */
    private static function assertMet(array $requirements): void
    {
        foreach ($requirements as $requirement) {
            $requirement->assertMet();
        }
    }

    /**
     * @param list<AdvisoryInterface> $advisories
     */
    private function record(array $advisories): void
    {
        foreach ($advisories as $advisory) {
            foreach ($advisory->warnings() as $warning) {
                $this->events->record(
                    $warning->event,
                    $warning->context,
                );
            }
        }
    }
}
