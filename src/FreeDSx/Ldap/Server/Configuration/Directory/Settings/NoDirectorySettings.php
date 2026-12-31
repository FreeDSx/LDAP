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

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\ServerOptions;

/**
 * For a server with no directory of its own, where every setting comes from the configured options.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoDirectorySettings implements DirectorySettingsInterface
{
    public function servedOver(ServerOptions $options): ServedSettings
    {
        return ServedSettings::ofOptions($options);
    }

    public function servedSchema(): ResolvedSchema
    {
        return new ResolvedSchema(
            new Schema(),
            new DateTimeImmutable(),
        );
    }

    public function ownsAny(): bool
    {
        return false;
    }
}
