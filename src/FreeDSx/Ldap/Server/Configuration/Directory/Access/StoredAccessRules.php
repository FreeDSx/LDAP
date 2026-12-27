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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadableAccessRuleException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Reads every access rule the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredAccessRules
{
    public function __construct(private ListEntryInterface $storage) {}

    /**
     * Leaves out an allow that cannot be read.
     *
     * @throws UnreadableAccessRuleException when a rule that may be a deny cannot be read
     */
    public function read(): ReadAccessRules
    {
        $rules = [];
        $skipped = [];
        $options = StorageListOptions::matchAll(
            ConfigDn::Access->dn()->normalize(),
            subtree: false,
            projection: EntryProjection::unbounded(),
        );

        foreach ($this->storage->list($options)->entries() as $entry) {
            try {
                $rules[] = AccessRuleEntry::read($entry);
            } catch (InvalidArgumentException $e) {
                $unreadable = new UnreadableAccessRuleException(
                    $entry->getDn(),
                    $e,
                );

                if (!AccessRuleEntry::isAllow($entry)) {
                    throw $unreadable;
                }

                $skipped[] = $unreadable;
            }
        }

        return new ReadAccessRules(
            $rules,
            $skipped,
        );
    }
}
