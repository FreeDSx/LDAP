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
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;

use function extension_loaded;

/**
 * The extensions a runner is built on must be loaded.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RunnerExtensionsRequirement implements RequirementInterface
{
    /**
     * @param list<string> $extensions
     * @param string $reason The error the server refuses to start with.
     */
    public function __construct(
        private array $extensions,
        private string $reason,
    ) {}

    public function assertMet(): void
    {
        foreach ($this->extensions as $extension) {
            if (!extension_loaded($extension)) {
                throw new RuntimeException($this->reason);
            }
        }
    }
}
