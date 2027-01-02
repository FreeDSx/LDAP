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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;

use function array_map;
use function array_values;
use function strtolower;

/**
 * The attributes a stored rule covers, by their primary names.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CoveredAttributes
{
    /**
     * The attributes a rule allowing every one does not reach.
     */
    public const PROTECTED = [
        AttributeTypeOid::NAME_USER_PASSWORD,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_HISTORY,
        AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
        AttributeTypeOid::NAME_USER_PKCS12,
    ];

    /**
     * @param list<string> $names
     * @param list<string> $protectedNames The names of every protected attribute.
     */
    private function __construct(
        public bool $isEvery,
        public array $names,
        public array $protectedNames,
    ) {}

    public static function of(
        AccessScope $scope,
        Schema $schema,
    ): self {
        $primary = static fn(string $name): string => strtolower($schema->canonicalAttributeName($name));

        return new self(
            $scope->coversEveryAttribute(),
            array_values(array_map(
                $primary,
                $scope->namedAttributes(),
            )),
            array_values(array_map(
                $primary,
                self::PROTECTED,
            )),
        );
    }
}
