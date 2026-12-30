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

namespace FreeDSx\Ldap\Server\ServerRunner\Worker;

use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function intdiv;
use function max;
use function min;

/**
 * How many workers a server accepts on, and what limits it to one when several are configured.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerLimit
{
    private const MAX_AUTO_DETECTED = 16;

    public function __construct(
        private ServerListenerOptionsInterface $options,
        private SystemResources $resources,
        private PhpRuntime $php,
        private bool $backendSupportsMultipleWorkers,
    ) {}

    /**
     * The configured count with auto-detection applied, or one when something limits it.
     */
    public function workers(): int
    {
        if ($this->options->isRunnerMode(RunnerMode::Pcntl) || $this->reason() !== null) {
            return 1;
        }

        return $this->requested();
    }

    /**
     * Whether several workers each bind the port for themselves, rather than share one listener.
     */
    public function bindsEachWorker(): bool
    {
        return $this->options->isRunnerMode(RunnerMode::Swoole) && $this->workers() > 1;
    }

    /**
     * What limits several configured workers to one, with the storage taking precedence.
     */
    public function reason(): ?ConcurrencyLimitReason
    {
        if ($this->options->isRunnerMode(RunnerMode::Pcntl) || $this->requested() === 1) {
            return null;
        }
        if (!$this->backendSupportsMultipleWorkers) {
            return ConcurrencyLimitReason::StorageNotShareable;
        }
        if ($this->options->isRunnerMode(RunnerMode::Fiber)) {
            return $this->canFork()
                ? null
                : ConcurrencyLimitReason::ForkUnavailable;
        }
        // Each worker binds the path anew, leaving only the last worker's socket reachable.
        if ($this->options->getNetworkConfig()->isUnixSocket()) {
            return ConcurrencyLimitReason::UnixSocket;
        }

        return null;
    }

    /**
     * The configured count with auto-detection applied.
     */
    public function requested(): int
    {
        $workers = $this->options->getRunnerConfig()->getWorkers();
        if ($workers !== RunnerConfig::AUTO_DETECT_WORKERS) {
            return $workers;
        }

        return min(
            $this->resources->cpuCount(),
            self::MAX_AUTO_DETECTED,
            $this->fittingMemory(),
        );
    }

    private function canFork(): bool
    {
        return $this->php->hasFunction('pcntl_fork')
            && $this->php->hasFunction('posix_kill');
    }

    private function fittingMemory(): int
    {
        $memoryLimit = $this->options->getRunnerConfig()->getMemoryLimit();
        if ($memoryLimit === null) {
            return self::MAX_AUTO_DETECTED;
        }
        $processes = intdiv(
            $memoryLimit,
            $this->memoryPerProcess(),
        );

        // A pool runs its background tasks in one more process.
        return max(
            1,
            $processes - 1,
        );
    }

    /**
     * The recommended minimum, or more when half of it is too little to admit the largest request allowed.
     */
    private function memoryPerProcess(): int
    {
        $network = $this->options->getNetworkConfig();

        return max(
            MemoryLimit::RECOMMENDED_MINIMUM,
            intdiv(
                MemoryLimit::RECOMMENDED_MINIMUM,
                2,
            ) + RequestBudget::headroomAdmitting(
                HeldRequests::admissionCost($network->getMaxRequestSize()),
                $network->getMaxHeldRequestSize(),
            ),
        );
    }
}
