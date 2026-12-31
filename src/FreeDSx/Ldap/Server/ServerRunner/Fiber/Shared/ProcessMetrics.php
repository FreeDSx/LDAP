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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\System\Files\FileException;

/**
 * Has each process of a pool record under its own id, and corrects what one that ended last published.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ProcessMetrics
{
    public function __construct(
        private StoredMetricsRecorder $recorder,
        private SharedFileMetricsStore $store,
    ) {}

    /**
     * @throws FileException
     */
    public function beginWorker(int $id): void
    {
        $this->store->claim($id);
        $this->recorder->beginWorker($id);
    }

    /**
     * @throws FileException
     */
    public function beginTaskProcess(int $id): void
    {
        $this->store->claim($id);
        $this->recorder->beginTaskProcess($id);
    }

    /**
     * Has the process that forks the others show them that one has ended.
     *
     * @throws FileException
     */
    public function ended(int $id): void
    {
        $this->store->takeOver($id);
        $this->recorder->endProcess($id);
        $this->store->publish();
    }
}
