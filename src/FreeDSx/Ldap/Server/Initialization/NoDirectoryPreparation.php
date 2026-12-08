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

namespace FreeDSx\Ldap\Server\Initialization;

/**
 * For a server that holds no directory of its own, such as a proxy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NoDirectoryPreparation implements DirectoryPreparationInterface
{
    public function prepareToRead(): void {}

    public function prepareToWrite(): void {}

    public function prepareToServe(): void {}

    public function assertRequirementsMet(): void {}
}
