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

use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * How the server waits under its runner.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface RuntimeInterface
{
    public function sleeper(): SleeperInterface;

    /**
     * Makes a new one each time since a stopped sleeper never sleeps again.
     */
    public function stoppableSleeper(): StoppableSleeperInterface;

    /**
     * What the runner needs of the process and the listener.
     *
     * @return list<RequirementInterface>
     */
    public function requirements(ServerListenerOptionsInterface $options): array;
}
