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

namespace FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * The part of the configuration that connections already open follow when it changes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface FollowedConfigurationInterface
{
    /**
     * Has the connections of this process decide by the configuration this was built with; call only when it is served.
     */
    public function adopt(): void;

    /**
     * Differs from an earlier answer once what the directory stores of it changed, or may have.
     */
    public function revision(): int;

    /**
     * Has the connections of this process decide by the given options and what the directory stores now.
     */
    public function follow(ServerListenerOptionsInterface $options): void;

    /**
     * Has them decide by what the directory stores now, keeping the options they already follow.
     */
    public function reread(): void;
}
