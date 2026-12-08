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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability;

/**
 * Stands in for storage that keeps no naming-context keys of its own.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NoNamingContextKeys implements NamingContextKeyStoreInterface
{
    public function mint(): void {}

    public function assertOnlyDeclaredInUse(): void {}

    public function dropUnused(): void {}
}
