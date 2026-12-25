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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

use function array_fill_keys;
use function array_filter;
use function array_map;
use function array_values;
use function count;
use function strtolower;

/**
 * Keeps the bind state each server records for a node out of what it syncs, and every node's credentials from all but a
 * read-write node.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeWithholding
{
    private const BIND_STATE = [
        ...UserPasswordState::RECORDED_BY_BIND,
        NodeEntry::ATTRIBUTE_BIND_MECHANISM,
    ];

    private const CREDENTIALS = [
        AttributeTypeOid::NAME_USER_PASSWORD,
        PasswordPolicyOid::NAME_PWD_HISTORY,
    ];

    private Dn $nodes;

    /**
     * @var array<string, true>
     */
    private array $bindState;

    /**
     * @var array<string, true>
     */
    private array $bindStateAndCredentials;

    public function __construct()
    {
        $this->nodes = ConfigDn::Nodes->dn();
        $this->bindState = self::namesOf(self::BIND_STATE);
        $this->bindStateAndCredentials = self::namesOf([
            ...self::BIND_STATE,
            ...self::CREDENTIALS,
        ]);
    }

    /**
     * Whether the filter could judge an entry by what the session is not sent, which holds for unknown attributes.
     */
    public function isNamedBy(
        FilterInterface $filter,
        TokenInterface $token,
    ): bool {
        $referenced = FilterAttributes::referenced($filter);

        if ($referenced === null) {
            return true;
        }

        $withheld = $this->withheldFor($token);

        foreach ($referenced as $name) {
            if (isset($withheld[$name])) {
                return true;
            }
        }

        return false;
    }

    /**
     * The entry without what the session is not sent, when it is a registered node.
     */
    public function withheldFrom(
        Entry $entry,
        TokenInterface $token,
    ): Entry {
        if (!$entry->getDn()->isDescendantOf($this->nodes)) {
            return $entry;
        }

        $withheld = $this->withheldFor($token);
        $attributes = $entry->getAttributes();
        $kept = array_values(array_filter(
            $attributes,
            static fn(Attribute $attribute): bool => !isset($withheld[strtolower($attribute->getName())]),
        ));

        if (count($kept) === count($attributes)) {
            return $entry;
        }

        return Entry::raw(
            $entry->getDn(),
            $kept,
        );
    }

    /**
     * @return array<string, true>
     */
    private function withheldFor(TokenInterface $token): array
    {
        // Another node's credentials are only exposure on a read-only node, which refuses every node bind.
        return $token instanceof NodeToken && $token->getNode()->role === NodeRole::ReadWrite
            ? $this->bindState
            : $this->bindStateAndCredentials;
    }

    /**
     * @param list<string> $names
     * @return array<string, true>
     */
    private static function namesOf(array $names): array
    {
        return array_fill_keys(
            array_map(
                strtolower(...),
                $names,
            ),
            true,
        );
    }
}
