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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;

use function hash;
use function hash_equals;
use function serialize;
use function sort;

/**
 * A registered node as it was when its session authenticated, bound to the entry and the passwords it held.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeIdentity
{
    private function __construct(
        public NodeId $id,
        public NodeRole $role,
        private string $credentialDigest,
        public ?string $bindMechanism,
    ) {}

    /**
     * The identity a node entry registers, or null when the entry does not describe one.
     */
    public static function fromEntry(Entry $entry): ?self
    {
        $uuid = $entry->getUuid();
        $role = NodeRole::tryFrom((string) $entry->get(NodeEntry::ATTRIBUTE_ROLE)?->firstValue());
        $name = $entry->getDn()->getRdn()->getValue();
        if ($uuid === null || $role === null || !NodeId::isValid($name)) {
            return null;
        }

        return new self(
            new NodeId($name),
            $role,
            self::digestOf(
                $uuid,
                $entry,
            ),
            $entry->get(NodeEntry::ATTRIBUTE_BIND_MECHANISM)?->firstValue(),
        );
    }

    /**
     * Whether this is still the same registration, holding the same passwords.
     */
    public function isSameAs(self $other): bool
    {
        return $this->id->toOrigin()->equals($other->id->toOrigin())
            && $this->role === $other->role
            && hash_equals(
                $this->credentialDigest,
                $other->credentialDigest,
            );
    }

    /**
     * Covers every password option, as a bind reads the password whatever options it carries.
     */
    private static function digestOf(
        string $uuid,
        Entry $entry,
    ): string {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);
        $parts = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (!$attribute->equals($password)) {
                continue;
            }
            foreach ($attribute->getValues() as $value) {
                $parts[] = [
                    $attribute->getDescription(),
                    $value,
                ];
            }
        }
        sort($parts);

        return hash(
            'sha256',
            serialize([
                $uuid,
                $parts,
            ]),
        );
    }
}
