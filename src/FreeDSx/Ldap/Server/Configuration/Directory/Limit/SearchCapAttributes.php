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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\SearchLimits;

use function array_keys;

/**
 * The search caps as attributes, both of the server-wide limits and of a rule.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SearchCapAttributes
{
    /**
     * Each cap's attribute, mapped to the name of the cap.
     */
    private const CAPS = [
        'freeDSxLimitSize' => 'maxSearchSize',
        'freeDSxLimitTime' => 'maxSearchTimeLimit',
        'freeDSxLimitPageSize' => 'maxSearchPageSize',
        'freeDSxLimitLookthrough' => 'maxSearchLookthrough',
        'freeDSxLimitPagedLookthrough' => 'maxSearchPagedLookthrough',
        'freeDSxLimitVlvLookthrough' => 'maxSearchVlvLookthrough',
        'freeDSxLimitPagingSessions' => 'maxPagingSessions',
        'freeDSxLimitLinkedValues' => 'maxLinkedValues',
    ];

    /**
     * @return list<string>
     */
    public static function names(): array
    {
        return array_keys(self::CAPS);
    }

    /**
     * @return array<string, list<string>> Without a cap that is not set.
     */
    public static function of(SearchLimits $limits): array
    {
        $set = $limits->caps();
        $attributes = [];

        foreach (self::CAPS as $attribute => $cap) {
            if (isset($set[$cap])) {
                $attributes[$attribute] = [(string) $set[$cap]];
            }
        }

        return $attributes;
    }

    /**
     * @return array<value-of<self::CAPS>, non-negative-int> Without a cap the entry does not hold.
     *
     * @throws InvalidArgumentException when the entry holds a value that is not a cap
     */
    public static function read(SettingValues $values): array
    {
        $caps = [];

        foreach (self::CAPS as $attribute => $cap) {
            $value = $values->nonNegativeInteger($attribute);

            if ($value !== null) {
                $caps[$cap] = $value;
            }
        }

        return $caps;
    }
}
