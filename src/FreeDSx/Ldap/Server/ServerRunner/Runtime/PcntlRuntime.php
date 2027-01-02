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

namespace FreeDSx\Ldap\Server\ServerRunner\Runtime;

use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Suits a process per client that may block while it waits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlRuntime implements RuntimeInterface
{
    public function sleeper(): SleeperInterface
    {
        return new BlockingSleeper();
    }

    public function stoppableSleeper(): StoppableSleeperInterface
    {
        return new BlockingStoppableSleeper();
    }

    public function requirements(ServerListenerOptionsInterface $options): array
    {
        return [
            new RunnerExtensionsRequirement(
                ['pcntl', 'posix'],
                'The pcntl and posix extensions are required to fork and manage child processes. '
                . 'Use the Fiber runner on Windows.',
            ),
        ];
    }
}
