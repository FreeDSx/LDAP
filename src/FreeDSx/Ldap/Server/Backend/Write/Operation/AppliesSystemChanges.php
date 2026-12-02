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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;

/**
 * Writes the bookkeeping a command carries alongside the caller's own changes.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait AppliesSystemChanges
{
    /**
     * Server-stamped values land on the entry beside the operational attributes, exempt from the user rules.
     *
     * @param list<Change> $changes
     */
    private function applySystemChanges(
        Entry $entry,
        array $changes,
    ): void {
        foreach ($changes as $change) {
            // A replace without values clears the attribute, as it does for a client.
            if ($change->getType() === Change::TYPE_REPLACE && $change->getAttribute()->count() > 0) {
                // Copied: a retried transaction applies the same command again.
                $entry->set(clone $change->getAttribute());

                continue;
            }
            if ($change->getType() === Change::TYPE_DELETE && $change->getAttribute()->count() > 0) {
                $this->removeHeldValues(
                    $entry,
                    $change->getAttribute(),
                );

                continue;
            }

            $entry->reset($change->getAttribute());
        }
    }

    /**
     * Removes only the named values still held, as another write may have changed them since they were read.
     */
    private function removeHeldValues(
        Entry $entry,
        Attribute $attribute,
    ): void {
        $held = $entry->get(
            $attribute,
            true,
        );

        if ($held === null) {
            return;
        }

        $held->remove(...$attribute->getValues());

        if ($held->count() === 0) {
            $entry->reset($held);
        }
    }
}
