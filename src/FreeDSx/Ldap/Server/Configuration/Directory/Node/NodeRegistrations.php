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
use FreeDSx\Ldap\Server\Backend\Auth\StrongPasswordHash;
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
     * @throws OperationException when it would change what names a node or remove this server
     */
    public function permits(RequestInterface $request): bool
    {
        if ($request instanceof AddRequest) {
            return NodeEntry::isNode($request->getEntry()->getDn());
        }
        if ($request instanceof ModifyRequest && NodeEntry::isNode($request->getDn())) {
            self::assertChangeable($request->getChanges());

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
        if (!self::hasOnlyStrongPasswords($entry)) {
            self::refuse('The password of a node must be stored as a salted one-way hash.');
        }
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
                'Only the password and the description of a registered node can be changed.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    private static function isChangeable(Attribute $attribute): bool
    {
        foreach (self::CHANGEABLE as $name) {
            if (strcasecmp($attribute->getName(), $name) === 0) {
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
        if ($this->own === null || !$this->own->equals($dn)) {
            return;
        }

        throw new OperationException(
            'A server cannot remove its own registration.',
            ResultCode::UNWILLING_TO_PERFORM,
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

    private static function hasOnlyStrongPasswords(Entry $entry): bool
    {
        $passwords = self::valuesOf(
            $entry,
            AttributeTypeOid::NAME_USER_PASSWORD,
        );

        foreach ($passwords as $password) {
            if (!StrongPasswordHash::matches($password)) {
                return false;
            }
        }

        return true;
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
