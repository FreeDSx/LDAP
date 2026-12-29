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

namespace FreeDSx\Ldap\Server\Configuration\Directory\StoredRule;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function array_map;
use function array_unique;
use function count;
use function strtolower;

/**
 * The name of a rule as the DN of its entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleName
{
    public static function toDn(
        string $name,
        ConfigDn $container,
    ): Dn {
        return new Dn('cn=' . Rdn::escape($name) . ',' . $container->value);
    }

    /**
     * @throws InvalidArgumentException when the entry holds another name beside the one in its DN
     */
    public static function of(Entry $entry): string
    {
        $names = (new SettingValues($entry))->all(AttributeTypeOid::NAME_CN);
        $rdn = $entry->getDn()->getRdn();
        $isNamedByCn = !$rdn->isMultivalued()
            && strtolower($rdn->getName()) === AttributeTypeOid::NAME_CN;

        if ($isNamedByCn && count($names) === 1) {
            return $names[0];
        }

        throw new InvalidArgumentException('A rule must have one name, the "cn" in its DN.');
    }

    /**
     * @throws InvalidArgumentException when two of the names would be stored in the same entry
     */
    public static function assertDistinct(
        ConfigDn $container,
        string ...$names,
    ): void {
        $entries = array_map(
            static fn(string $name): string => self::toDn(
                $name,
                $container,
            )->normalizedString(),
            $names,
        );

        if (count(array_unique($entries)) !== count($entries)) {
            throw new InvalidArgumentException('Each rule must have a name of its own.');
        }
    }
}
