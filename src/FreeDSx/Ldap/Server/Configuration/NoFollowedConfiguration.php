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
 * For a server whose open connections keep the configuration they were accepted under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoFollowedConfiguration implements FollowedConfigurationInterface
{
    public function adopt(): void {}

    public function revision(): int
    {
        return 0;
    }

    public function follow(ServerListenerOptionsInterface $options): void {}

    public function reread(): void {}
}
