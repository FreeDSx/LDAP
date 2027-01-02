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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;

use function count;
use function sprintf;
use function strtolower;

/**
 * The name of a rule or schema as the DN of its entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryName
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

        throw new InvalidArgumentException('The entry must have one name, the "cn" in its DN.');
    }

    /**
     * @throws InvalidArgumentException when two of the names would be stored in the same entry
     */
    public static function assertDistinct(
        ConfigDn $container,
        string ...$names,
    ): void {
        $used = [];

        foreach ($names as $name) {
            $entry = self::toDn(
                $name,
                $container,
            )->normalizedString();

            if (isset($used[$entry])) {
                throw new InvalidArgumentException(sprintf(
                    'The name "%s" is already used. Each rule must have a name of its own.',
                    $name,
                ));
            }
            $used[$entry] = true;
        }
    }
}
