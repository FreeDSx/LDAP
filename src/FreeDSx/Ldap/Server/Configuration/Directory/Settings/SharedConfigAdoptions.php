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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\ServerOptions;
use WeakMap;

/**
 * Remembers how the shared configuration was adopted into each options object a replica serves.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SharedConfigAdoptions
{
    /**
     * @var WeakMap<ServerOptions, SharedConfigAdoption>
     */
    private WeakMap $adoptions;

    public function __construct()
    {
        $this->adoptions = new WeakMap();
    }

    public function record(
        ServerOptions $options,
        SharedConfigAdoption $adoption,
    ): void {
        $this->adoptions[$options] = $adoption;
    }

    /**
     * How the shared configuration was adopted into the options, or null when it never was.
     */
    public function of(ServerOptions $options): ?SharedConfigAdoption
    {
        return $this->adoptions[$options] ?? null;
    }
}
