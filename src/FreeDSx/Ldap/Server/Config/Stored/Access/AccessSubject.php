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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Validation\Syntax\OidSyntaxValidator;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Who a stored access rule is for.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AccessSubject
{
    private const DEFAULT_MEMBER_ATTRIBUTE = 'member';

    private function __construct(
        private AccessSubjectKind $kind,
        private string $value = '',
        private string $memberAttribute = self::DEFAULT_MEMBER_ATTRIBUTE,
    ) {}

    /**
     * @internal
     */
    public static function identity(AccessSubjectKind $identity): self
    {
        return new self($identity);
    }

    /**
     * The identity bound as the entry.
     *
     * @throws InvalidArgumentException when the DN is invalid, empty, or within cn=config or cn=shared
     */
    public static function user(string $dn): self
    {
        return self::named(
            AccessSubjectKind::User,
            $dn,
        );
    }

    /**
     * Every identity bound as an entry within the subtree.
     *
     * @throws InvalidArgumentException when the DN is invalid, empty, or within cn=config or cn=shared
     */
    public static function userSubtree(string $dn): self
    {
        return self::named(
            AccessSubjectKind::UserSubtree,
            $dn,
        );
    }

    /**
     * Every member of the group, directly or through a group nested in it.
     *
     * @throws InvalidArgumentException when the DN is invalid, empty, or within cn=config or cn=shared
     */
    public static function group(
        string $dn,
        string $memberAttribute = self::DEFAULT_MEMBER_ATTRIBUTE,
    ): self {
        if (!(new OidSyntaxValidator())->isValid($memberAttribute)) {
            throw new InvalidArgumentException('The member attribute of a group must be the name of an attribute.');
        }

        return self::named(
            AccessSubjectKind::Group,
            $dn,
            $memberAttribute,
        );
    }

    /**
     * The registered node with the id.
     *
     * @throws InvalidArgumentException when it is no node id
     */
    public static function node(string $id): self
    {
        return new self(
            AccessSubjectKind::Node,
            (new NodeId($id))->toString(),
        );
    }

    /**
     * @internal
     */
    public function getKind(): AccessSubjectKind
    {
        return $this->kind;
    }

    /**
     * The DN or node id it names or an empty string.
     */
    public function getValue(): string
    {
        return $this->value;
    }

    public function getMemberAttribute(): string
    {
        return $this->memberAttribute;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function named(
        AccessSubjectKind $kind,
        string $dn,
        string $memberAttribute = self::DEFAULT_MEMBER_ATTRIBUTE,
    ): self {
        if (!ConfigDn::isOutside($dn)) {
            throw new InvalidArgumentException(
                'A user, subtree of users or group must be the DN of an entry outside cn=config and cn=shared.',
            );
        }

        return new self(
            $kind,
            $dn,
            $memberAttribute,
        );
    }
}
