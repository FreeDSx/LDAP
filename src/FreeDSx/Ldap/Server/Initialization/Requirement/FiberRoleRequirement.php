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
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;

use function sprintf;

/**
 * A proxy or replica would block every client of the process while it connects to its other server.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FiberRoleRequirement implements RequirementInterface
{
    public function __construct(private ServerListenerOptionsInterface $options) {}

    public function assertMet(): void
    {
        if (!$this->options instanceof ServerOptions) {
            $this->refuse('proxy');
        }
        if ($this->options->getConsumerConfig() !== null) {
            $this->refuse('replica');
        }
    }

    private function refuse(string $role): never
    {
        throw new RuntimeException(sprintf(
            'The Fiber runner cannot run a %s. Use the PCNTL or Swoole runner.',
            $role,
        ));
    }
}
