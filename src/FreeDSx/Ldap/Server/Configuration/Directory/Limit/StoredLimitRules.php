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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadableRuleException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Reads every search limit rule the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredLimitRules
{
    public function __construct(private ListEntryInterface $storage) {}

    /**
     * @return list<StoredSearchLimitRule>
     *
     * @throws UnreadableRuleException when any rule cannot be read
     */
    public function read(): array
    {
        $rules = [];
        $options = StorageListOptions::matchAll(
            ConfigDn::Limits->dn()->normalize(),
            subtree: false,
            projection: EntryProjection::unbounded(),
        );

        foreach ($this->storage->list($options)->entries() as $entry) {
            try {
                $rules[] = LimitRuleEntry::read($entry);
            } catch (InvalidArgumentException $e) {
                throw new UnreadableRuleException(
                    $entry->getDn(),
                    $e,
                );
            }
        }

        return $rules;
    }
}
