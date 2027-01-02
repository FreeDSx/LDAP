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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime\Process;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolFilesInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\SharedReloadRequester;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;

/**
 * Suits several processes that share files.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PooledFiberProcessRuntime implements ProcessRuntimeInterface
{
    public function __construct(
        private PoolFilesInterface $files,
        private ReloadRounds $reloadRounds,
    ) {}

    public function reloadRequester(): ReloadRequesterInterface
    {
        return new SharedReloadRequester($this->reloadRounds);
    }

    public function metricsStore(): MetricsStoreInterface
    {
        return new SharedFileMetricsStore(new SharedTexts($this->files->metrics()));
    }
}
