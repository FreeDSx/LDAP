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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function intdiv;
use function max;
use function min;

/**
 * How many workers a server accepts on, and what keeps it to one.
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
        private ProcessTraits $traits,
        private WorkerLimits $queryWorkers = new WorkerLimits(),
    ) {}

    /**
     * The wanted count, or one when the server can run no more.
     */
    public function workers(): int
    {
        return $this->singleWorkerReason() === null
            ? $this->wanted()
            : 1;
    }

    /**
     * The configured count with auto-detection applied, whether or not the server can run it.
     */
    public function wanted(): int
    {
        if ($this->options->isRunnerMode(RunnerMode::Pcntl)) {
            return 1;
        }
        $workers = $this->options->getRunnerConfig()->getWorkers();

        return $workers === RunnerConfig::AUTO_DETECT_WORKERS
            ? $this->autoDetected()
            : $workers;
    }

    /**
     * What keeps the server from running several workers, with the storage taking precedence.
     */
    public function singleWorkerReason(): ?SingleWorkerReason
    {
        return match (true) {
            $this->options->isRunnerMode(RunnerMode::Pcntl) => null,
            !$this->traits->supportsMultipleWorkers => SingleWorkerReason::StorageNotShareable,
            !$this->canStartWorkers() => SingleWorkerReason::ProcessesUnavailable,
            $this->traits->ownObjects !== [] => SingleWorkerReason::ObjectsNotShareable,
            default => null,
        };
    }

    /**
     * @return list<string> The settings with objects that the workers would not get.
     */
    public function ownObjects(): array
    {
        return $this->traits->ownObjects;
    }

    private function autoDetected(): int
    {
        return min(
            $this->resources->cpuCount(),
            self::MAX_AUTO_DETECTED,
            $this->fittingMemory(),
        );
    }

    private function canStartWorkers(): bool
    {
        return $this->php->isWindows()
            ? $this->php->hasFunction('proc_open') && $this->php->autoloadFiles() !== []
            : $this->php->hasFunction('pcntl_fork') && $this->php->hasFunction('posix_kill');
    }

    private function fittingMemory(): int
    {
        $memoryLimit = $this->queryWorkers->memoryLeft($this->options->getRunnerConfig()->getMemoryLimit());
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
