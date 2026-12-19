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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

use function strcasecmp;

/**
 * The attributes holding an account's hash material, which a read-only node reads only as its credential policy allows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CredentialAttributes
{
    private const NAMES = [
        AttributeTypeOid::NAME_USER_PASSWORD,
        PasswordPolicyOid::NAME_PWD_HISTORY,
    ];

    /**
     * Whether the description names a credential with any options, or a type descending from one.
     */
    public static function isCredential(
        string $description,
        ?Schema $schema,
    ): bool {
        $type = Attribute::normalizeName($description);

        foreach (self::NAMES as $name) {
            $isNamed = strcasecmp(
                $type,
                $name,
            ) === 0;
            $isTyped = $schema?->isTypeOrSubtypeOf(
                $type,
                $name,
            ) === true;

            if ($isNamed || $isTyped) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the identity is a node that is not read-write, which receives credentials only as its policy allows.
     */
    public static function areRestrictedFor(TokenInterface $token): bool
    {
        return $token instanceof NodeToken
            && $token->getNode()->role !== NodeRole::ReadWrite;
    }
}
