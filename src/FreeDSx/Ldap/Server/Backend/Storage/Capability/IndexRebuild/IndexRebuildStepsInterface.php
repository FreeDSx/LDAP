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
 * Storage work a reindex runs around re-storing every entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface IndexRebuildStepsInterface
{
    /**
     * Runs in the reindex transaction before any entry is re-stored.
     */
    public function beforeRestore(): void;

    /**
     * Runs once the reindex transaction commits.
     */
    public function afterCommit(): void;
}
