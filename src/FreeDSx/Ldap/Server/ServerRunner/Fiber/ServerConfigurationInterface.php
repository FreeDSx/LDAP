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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;

/**
 * What a process serving many clients is configured with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ServerConfigurationInterface
{
    public function served(): ServedConfiguration;

    /**
     * A failure keeps the configuration.
     *
     * @return bool whether a new configuration was adopted
     */
    public function reload(): bool;

    /**
     * Whether another process of the server applied a reload that failed in this one.
     */
    public function isBehind(): bool;

    /**
     * A reload replaces it too.
     */
    public function events(): EventLogger;
}
