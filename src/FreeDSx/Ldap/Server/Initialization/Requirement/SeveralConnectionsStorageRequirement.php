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
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\ServerOptions;

use function sprintf;

/**
 * An in-memory SQLite database belongs to one connection, and a runner whose clients share a process opens several.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SeveralConnectionsStorageRequirement implements RequirementInterface
{
    public function __construct(private ServerOptions $options) {}

    public function assertMet(): void
    {
        $storageConfig = $this->options->getDatabaseConfig()->getStorageConfig();

        if (!$storageConfig instanceof PdoConfig || $storageConfig->isMultiProcessSafe()) {
            return;
        }

        throw new RuntimeException(sprintf(
            'The %s runner opens several database connections, so an in-memory SQLite database is not supported.',
            $this->options->getRunnerConfig()->getMode()->name,
        ));
    }
}
