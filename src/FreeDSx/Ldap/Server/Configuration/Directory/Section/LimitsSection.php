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
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

use function array_keys;

/**
 * The search and entry limits held in a cn=shared entry, where an absent one takes its default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LimitsSection implements ConfigSectionInterface
{
    private const OBJECT_CLASS = 'freeDSxLimits';

    /**
     * Each search cap's attribute, mapped to the search limits setting it holds.
     */
    private const SEARCH_CAPS = [
        'freeDSxLimitSize' => 'maxSearchSize',
        'freeDSxLimitTime' => 'maxSearchTimeLimit',
        'freeDSxLimitPageSize' => 'maxSearchPageSize',
        'freeDSxLimitLookthrough' => 'maxSearchLookthrough',
        'freeDSxLimitPagedLookthrough' => 'maxSearchPagedLookthrough',
        'freeDSxLimitVlvLookthrough' => 'maxSearchVlvLookthrough',
        'freeDSxLimitPagingSessions' => 'maxPagingSessions',
        'freeDSxLimitLinkedValues' => 'maxLinkedValues',
    ];

    private const ATTRIBUTE_VALUES = 'freeDSxLimitAttributeValues';

    private const VALUE_BYTES = 'freeDSxLimitValueBytes';

    private const ENTRY_BYTES = 'freeDSxLimitEntryBytes';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = ConfigDn::Limits->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            ...array_keys(self::SEARCH_CAPS),
            self::ATTRIBUTE_VALUES,
            self::VALUE_BYTES,
            self::ENTRY_BYTES,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return $this->entryOf(ServedSettings::ofOptions($options));
    }

    public function entryOf(ServedSettings $settings): Entry
    {
        return Entry::fromArray(
            ConfigDn::Limits->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['limits'],
                ...self::searchCapsOf($settings->searchLimits),
                self::ATTRIBUTE_VALUES => [(string) $settings->entryLimits->getMaxAttributeValues()],
                self::VALUE_BYTES => [(string) $settings->entryLimits->getMaxValueBytes()],
                self::ENTRY_BYTES => [(string) $settings->entryLimits->getMaxEntryBytes()],
            ],
        );
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(
            searchLimits: $this->searchLimitsOf($entry),
            entryLimits: $this->entryLimitsOf($entry),
        );
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function searchLimitsOf(Entry $entry): SearchLimitSettings
    {
        $caps = [];
        $values = new SettingValues($entry);

        foreach (self::SEARCH_CAPS as $attribute => $setting) {
            $cap = $values->nonNegativeInteger($attribute);

            if ($cap !== null) {
                $caps[$setting] = $cap;
            }
        }

        // A cap the entry does not hold is left out, and takes its default.
        return new SearchLimitSettings(...$caps);
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function entryLimitsOf(Entry $entry): EntryLimitSettings
    {
        $values = new SettingValues($entry);
        $defaults = new EntryLimitSettings();

        return new EntryLimitSettings(
            maxAttributeValues: $values->zeroOrAtLeast(
                self::ATTRIBUTE_VALUES,
                EntryLimitSettings::MIN_ATTRIBUTE_VALUES,
            ) ?? $defaults->getMaxAttributeValues(),
            maxValueBytes: $values->zeroOrAtLeast(
                self::VALUE_BYTES,
                EntryLimitSettings::MIN_VALUE_BYTES,
            ) ?? $defaults->getMaxValueBytes(),
            maxEntryBytes: $values->zeroOrAtLeast(
                self::ENTRY_BYTES,
                EntryLimitSettings::MIN_ENTRY_BYTES,
            ) ?? $defaults->getMaxEntryBytes(),
        );
    }

    public function assertValid(Entry $entry): void
    {
        $this->searchLimitsOf($entry);
        $this->entryLimitsOf($entry);
    }

    /**
     * @return array<key-of<self::SEARCH_CAPS>, array{string}> Without a cap left to its default bound.
     */
    private static function searchCapsOf(SearchLimitSettings $limits): array
    {
        $caps = [
            'freeDSxLimitSize' => $limits->getMaxSearchSize(),
            'freeDSxLimitTime' => $limits->getMaxSearchTimeLimit(),
            'freeDSxLimitPageSize' => $limits->getMaxSearchPageSize(),
            'freeDSxLimitLookthrough' => $limits->getMaxSearchLookthrough(),
            'freeDSxLimitPagedLookthrough' => $limits->getMaxSearchPagedLookthrough(),
            'freeDSxLimitVlvLookthrough' => $limits->getMaxSearchVlvLookthrough(),
            'freeDSxLimitPagingSessions' => $limits->getMaxPagingSessions(),
            'freeDSxLimitLinkedValues' => $limits->getMaxLinkedValues(),
        ];
        $attributes = [];

        foreach ($caps as $attribute => $cap) {
            if ($cap !== null) {
                $attributes[$attribute] = [(string) $cap];
            }
        }

        return $attributes;
    }
}
