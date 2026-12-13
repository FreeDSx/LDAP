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

namespace FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

use function array_fill_keys;
use function array_filter;
use function array_map;
use function array_values;
use function count;
use function strtolower;

/**
 * Keeps the state a server records for a registered node's binds out of what it syncs, since each server keeps its own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeBindState
{
    private Dn $nodes;

    /**
     * @var array<string, true>
     */
    private array $withheld;

    public function __construct()
    {
        $this->nodes = ConfigDn::Nodes->dn();
        $this->withheld = array_fill_keys(
            array_map(
                strtolower(...),
                UserPasswordState::RECORDED_BY_BIND,
            ),
            true,
        );
    }

    /**
     * Whether the filter could judge an entry by its bind state, which holds for a filter whose attributes are unknown.
     */
    public function isNamedBy(FilterInterface $filter): bool
    {
        $referenced = FilterAttributes::referenced($filter);

        if ($referenced === null) {
            return true;
        }

        foreach ($referenced as $name) {
            if (isset($this->withheld[$name])) {
                return true;
            }
        }

        return false;
    }

    /**
     * The entry without the bind state, when it is a registered node.
     */
    public function withheldFrom(Entry $entry): Entry
    {
        if (!$entry->getDn()->isDescendantOf($this->nodes)) {
            return $entry;
        }

        $attributes = $entry->getAttributes();
        $kept = array_values(array_filter(
            $attributes,
            fn(Attribute $attribute): bool => !isset($this->withheld[strtolower($attribute->getName())]),
        ));

        if (count($kept) === count($attributes)) {
            return $entry;
        }

        return Entry::raw(
            $entry->getDn(),
            $kept,
        );
    }
}
