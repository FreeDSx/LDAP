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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\ServerRunner\Worker\SingleWorkerReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;

use function implode;
use function sprintf;

/**
 * Several configured workers must be able to run.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkersRequirement implements RequirementInterface
{
    public function __construct(
        private RunnerConfig $config,
        private WorkerLimit $limit,
    ) {}

    public function assertMet(): void
    {
        $workers = $this->config->getWorkers();
        $reason = $this->limit->singleWorkerReason();
        // A count of 0 leaves the number to the server.
        if ($workers <= 1 || $reason === null) {
            return;
        }

        throw new RuntimeException(sprintf(
            'The server cannot run %d workers: %s. Set the workers to 1, or to 0 to let the server choose.',
            $workers,
            match ($reason) {
                SingleWorkerReason::StorageNotShareable => 'in-memory storage cannot be shared between processes',
                SingleWorkerReason::ProcessesUnavailable => 'PHP needs the functions of the pcntl and posix extensions '
                    . 'to start them, or the proc_* functions and the autoloader of Composer on Windows',
                SingleWorkerReason::ObjectsNotShareable => 'on Windows, a setup file must set the objects of these '
                    . 'settings: ' . implode(
                        ', ',
                        $this->limit->ownObjects(),
                    ),
            },
        ));
    }
}
