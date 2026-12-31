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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\ServerOptions;

/**
 * The settings the directory owns, served in place of the configured options wherever they are stored.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface DirectorySettingsInterface
{
    /**
     * The stored settings, over the configured ones where none are stored.
     *
     * @throws InvalidArgumentException when a stored setting holds a value its section does not accept
     */
    public function servedOver(ServerOptions $options): ServedSettings;

    /**
     * The schema to serve, holding every definition the directory stores.
     *
     * @throws InvalidArgumentException when the server cannot use a stored definition
     */
    public function servedSchema(): ResolvedSchema;

    /**
     * Whether the directory owns any settings a reload can read without a config reloader.
     */
    public function ownsAny(): bool;
}
