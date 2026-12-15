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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild;

/**
 * Stands in for storage whose indexes are rebuilt entirely by re-storing each entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NoIndexRebuildSteps implements IndexRebuildStepsInterface
{
    public function beforeRestore(): void {}

    public function afterCommit(): void {}
}
