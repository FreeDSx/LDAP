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
use function in_array;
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
    private const PROTECTED = [
        AttributeTypeOid::NAME_USER_PASSWORD,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_HISTORY,
    ];

    /**
     * @param list<string> $ordinary
     * @param list<string> $protected
     * @param list<string> $protectedNames The names of every protected attribute.
     */
    private function __construct(
        public bool $isEvery,
        public array $ordinary,
        public array $protected,
        public array $protectedNames,
        public string $password,
    ) {}

    public static function of(
        AccessScope $scope,
        Schema $schema,
    ): self {
        $primary = static fn(string $name): string => strtolower($schema->canonicalAttributeName($name));
        $protectedNames = array_values(array_map(
            $primary,
            self::PROTECTED,
        ));
        $ordinary = [];
        $protected = [];

        foreach ($scope->namedAttributes() as $attribute) {
            $name = $primary($attribute);

            if (in_array($name, $protectedNames, true)) {
                $protected[] = $name;
            } else {
                $ordinary[] = $name;
            }
        }

        return new self(
            $scope->coversEveryAttribute(),
            $ordinary,
            $protected,
            $protectedNames,
            $primary(AttributeTypeOid::NAME_USER_PASSWORD),
        );
    }

    /**
     * @return list<string>
     */
    public function named(): array
    {
        return [
            ...$this->ordinary,
            ...$this->protected,
        ];
    }
}
