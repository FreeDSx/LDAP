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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\ServerRunner\Worker\SingleWorkerReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;

/**
 * Warns that objects set outside a setup file keep the server to one process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ObjectsNotSharedAdvisory implements AdvisoryInterface
{
    public function __construct(private WorkerLimit $limit) {}

    public function warnings(): array
    {
        $isLimited = $this->limit->singleWorkerReason() === SingleWorkerReason::ObjectsNotShareable
            && $this->limit->wanted() > 1;

        return $isLimited
            ? [InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::ObjectsNotShared,
                [EventContext::SETTINGS => $this->limit->ownObjects()],
            )]
            : [];
    }
}
