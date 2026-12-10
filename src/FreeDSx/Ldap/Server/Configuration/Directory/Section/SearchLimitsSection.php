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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryUuid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

use function array_keys;

/**
 * The search caps held in cn=limits,cn=config; an absent cap takes its default and the per-identity rules stay in PHP.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SearchLimitsSection implements ConfigSectionInterface
{
    public const DN = 'cn=limits,' . NamingContextRegistry::CONFIG_SUFFIX;

    private const OBJECT_CLASS = 'freeDSxLimits';

    /**
     * Each cap's attribute, mapped to the search limits setting it holds.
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
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = new Dn(self::DN);
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return array_keys(self::CAPS);
    }

    public function seed(ServerOptions $options): Entry
    {
        $attributes = [
            'objectClass' => [
                ObjectClassOid::NAME_TOP,
                ConfigContextBuilder::OBJECT_CLASS,
                self::OBJECT_CLASS,
            ],
            'cn' => ['limits'],
            AttributeTypeOid::NAME_ENTRY_UUID => [ConfigEntryUuid::SearchLimits->value],
        ];
        $caps = self::capsOf($options->getSearchLimitsConfig());

        foreach (self::CAPS as $attribute => $setting) {
            if ($caps[$setting] !== null) {
                $attributes[$attribute] = [(string) $caps[$setting]];
            }
        }

        return Entry::fromArray(
            self::DN,
            $attributes,
        );
    }

    public function applyTo(
        ServerOptions $options,
        Entry $entry,
    ): void {
        $options->setSearchLimitsConfig(self::configFrom(
            $entry,
            $options->getSearchLimitsConfig(),
        ));
    }

    public function assertValid(Entry $entry): void
    {
        self::configFrom(
            $entry,
            new SearchLimitsConfig(),
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function configFrom(
        Entry $entry,
        SearchLimitsConfig $configured,
    ): SearchLimitsConfig {
        $caps = [];
        $values = new SettingValues($entry);

        foreach (self::CAPS as $attribute => $setting) {
            $cap = $values->nonNegativeInteger($attribute);

            if ($cap !== null) {
                $caps[$setting] = $cap;
            }
        }

        // A cap the entry does not hold is left out, and takes the default the section starts with.
        return new SearchLimitsConfig(
            ...$caps,
            searchLimitRules: $configured->getSearchLimitRules(),
        );
    }

    /**
     * @return array<value-of<self::CAPS>, int|null>
     */
    private static function capsOf(SearchLimitsConfig $config): array
    {
        return [
            'maxSearchSize' => $config->getMaxSearchSize(),
            'maxSearchTimeLimit' => $config->getMaxSearchTimeLimit(),
            'maxSearchPageSize' => $config->getMaxSearchPageSize(),
            'maxSearchLookthrough' => $config->getMaxSearchLookthrough(),
            'maxSearchPagedLookthrough' => $config->getMaxSearchPagedLookthrough(),
            'maxSearchVlvLookthrough' => $config->getMaxSearchVlvLookthrough(),
            'maxPagingSessions' => $config->getMaxPagingSessions(),
            'maxLinkedValues' => $config->getMaxLinkedValues(),
        ];
    }
}
