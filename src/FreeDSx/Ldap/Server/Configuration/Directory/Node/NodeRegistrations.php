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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;

use function array_push;
use function array_values;
use function count;
use function strcasecmp;

/**
 * What may be written to the entries registering the servers of the topology.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeRegistrations
{
    private const CHANGEABLE = [
        AttributeTypeOid::NAME_USER_PASSWORD,
        AttributeTypeOid::NAME_DESCRIPTION,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        NodeEntry::ATTRIBUTE_ROTATION_REQUESTED,
        ...NodeEntry::CREDENTIAL_POLICY,
    ];

    private ?Dn $own;

    /**
     * @param ?NodeId $own The id of this server, whose own registration stays.
     */
    public function __construct(?NodeId $own = null)
    {
        $this->own = $own === null
            ? null
            : NodeEntry::dnOf($own);
    }

    /**
     * Whether the request registers, changes or removes a node.
     *
     * @throws OperationException when it would change what names a node, or remove or disable this server
     */
    public function permits(RequestInterface $request): bool
    {
        if ($request instanceof AddRequest) {
            return NodeEntry::isNode($request->getEntry()->getDn());
        }
        if ($request instanceof ModifyRequest && NodeEntry::isNode($request->getDn())) {
            self::assertChangeable($request->getChanges());
            $this->assertNotDisablingOwn($request);

            return true;
        }
        if ($request instanceof DeleteRequest && NodeEntry::isNode($request->getDn())) {
            $this->assertNotOwn($request->getDn());

            return true;
        }

        return false;
    }

    /**
     * Refuses an entry that would be stored where a node is registered without being a usable registration.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        if (!NodeEntry::isNode($entry->getDn())) {
            return;
        }
        if (!self::isNamedByNodeId($entry)) {
            self::refuse('A node is named by one cn that is a valid node id.');
        }
        if (!self::isOfNodeClass($entry)) {
            self::refuse('Only a freeDSxNode entry can be registered as a node.');
        }
        if (!self::hasRole($entry)) {
            self::refuse('The role of a node must be "read-write" or "read-only".');
        }
        if (self::tagsRotationRequest($entry)) {
            self::refuse('A rotation request cannot carry options.');
        }
        self::assertUsablePolicy($entry);
    }

    private static function tagsRotationRequest(Entry $entry): bool
    {
        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->hasOptions() && self::isAnyOf($attribute, [NodeEntry::ATTRIBUTE_ROTATION_REQUESTED])) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<Change> $changes
     *
     * @throws OperationException
     */
    private static function assertChangeable(array $changes): void
    {
        foreach ($changes as $change) {
            if (self::isChangeable($change->getAttribute())) {
                continue;
            }

            throw new OperationException(
                'The modify names an attribute that cannot be changed on a node.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    private static function isChangeable(Attribute $attribute): bool
    {
        return self::isAnyOf(
            $attribute,
            self::CHANGEABLE,
        );
    }

    private static function isPolicy(Attribute $attribute): bool
    {
        return self::isAnyOf(
            $attribute,
            NodeEntry::CREDENTIAL_POLICY,
        );
    }

    /**
     * @param list<string> $names
     */
    private static function isAnyOf(
        Attribute $attribute,
        array $names,
    ): bool {
        foreach ($names as $name) {
            $matches = strcasecmp(
                $attribute->getName(),
                $name,
            ) === 0;

            if ($matches) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws OperationException
     */
    private function assertNotOwn(Dn $dn): void
    {
        if (!$this->isOwn($dn)) {
            return;
        }

        throw new OperationException(
            'A server cannot remove its own registration.',
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertNotDisablingOwn(ModifyRequest $request): void
    {
        if (!$this->isOwn($request->getDn())) {
            return;
        }

        foreach ($request->getChanges() as $change) {
            if (!self::setsLock($change)) {
                continue;
            }

            throw new OperationException(
                'A server cannot disable its own registration.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    private function isOwn(Dn $dn): bool
    {
        return $this->own !== null
            && $this->own->equals($dn);
    }

    private static function setsLock(Change $change): bool
    {
        $attribute = $change->getAttribute();

        return $change->getType() !== Change::TYPE_DELETE
            && $attribute->count() > 0
            && self::isAnyOf(
                $attribute,
                [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
            );
    }

    private static function isNamedByNodeId(Entry $entry): bool
    {
        $rdn = $entry->getDn()->getRdn();

        if ($rdn->isMultivalued() || !NodeId::isValid($rdn->getValue())) {
            return false;
        }
        $name = self::soleValue(
            $entry,
            AttributeTypeOid::NAME_CN,
        );

        return strcasecmp($rdn->getName(), AttributeTypeOid::NAME_CN) === 0
            && $name !== null
            && strcasecmp($name, $rdn->getValue()) === 0;
    }

    private static function isOfNodeClass(Entry $entry): bool
    {
        return $entry
            ->get(AttributeTypeOid::NAME_OBJECT_CLASS)
            ?->has(
                NodeEntry::OBJECT_CLASS,
                caseSensitive: false,
            ) === true;
    }

    private static function hasRole(Entry $entry): bool
    {
        $role = self::soleValue(
            $entry,
            NodeEntry::ATTRIBUTE_ROLE,
        );

        // Held to the exact value, so a later check reading the role compares it as stored.
        return $role !== null
            && NodeRole::tryFrom($role) !== null;
    }

    /**
     * Checked whatever the schema mode, as a value lost under an option or unreadable as a DN could drop a deny.
     *
     * @throws OperationException
     */
    private static function assertUsablePolicy(Entry $entry): void
    {
        $held = false;

        foreach ($entry->getAttributes() as $attribute) {
            if (!self::isPolicy($attribute) || $attribute->count() === 0) {
                continue;
            }
            if ($attribute->hasOptions()) {
                self::refuse('A credential policy attribute cannot carry options.');
            }
            foreach ($attribute->getValues() as $value) {
                if (!Dn::isValid($value)) {
                    self::refuse('A credential policy value must be a DN.');
                }
            }
            $held = true;
        }
        $role = self::soleValue(
            $entry,
            NodeEntry::ATTRIBUTE_ROLE,
        );

        if ($held && $role !== NodeRole::ReadOnly->value) {
            self::refuse('Only a read-only node can hold a credential policy.');
        }
    }

    /**
     * The one value an attribute holds under any options, or null when it holds none or several that could disagree.
     */
    private static function soleValue(
        Entry $entry,
        string $name,
    ): ?string {
        $values = self::valuesOf(
            $entry,
            $name,
        );

        return count($values) === 1
            ? $values[0]
            : null;
    }

    /**
     * @return list<string>
     */
    private static function valuesOf(
        Entry $entry,
        string $name,
    ): array {
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (strcasecmp($attribute->getName(), $name) === 0) {
                array_push(
                    $values,
                    ...array_values($attribute->getValues()),
                );
            }
        }

        return $values;
    }

    /**
     * @throws OperationException
     */
    private static function refuse(string $diagnostic): never
    {
        throw new OperationException(
            $diagnostic,
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }
}
