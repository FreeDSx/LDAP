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
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

use function array_keys;

/**
 * The search caps held in a cn=shared entry; an absent cap takes its default and the per-identity rules stay in PHP.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SearchLimitsSection implements ConfigSectionInterface
{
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
        $this->dn = ConfigDn::Limits->dn();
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
        return $this->entryOf(ServedSettings::ofOptions($options));
    }

    public function entryOf(ServedSettings $settings): Entry
    {
        $attributes = [
            'objectClass' => [
                ObjectClassOid::NAME_TOP,
                ConfigContextBuilder::OBJECT_CLASS,
                self::OBJECT_CLASS,
            ],
            'cn' => ['limits'],
        ];
        $caps = self::capsOf($settings->searchLimits);

        foreach (self::CAPS as $attribute => $setting) {
            if ($caps[$setting] !== null) {
                $attributes[$attribute] = [(string) $caps[$setting]];
            }
        }

        return Entry::fromArray(
            ConfigDn::Limits->value,
            $attributes,
        );
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(searchLimits: $this->settingsOf($entry));
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function settingsOf(Entry $entry): SearchLimitSettings
    {
        $caps = [];
        $values = new SettingValues($entry);

        foreach (self::CAPS as $attribute => $setting) {
            $cap = $values->nonNegativeInteger($attribute);

            if ($cap !== null) {
                $caps[$setting] = $cap;
            }
        }

        // A cap the entry does not hold is left out, and takes its default.
        return new SearchLimitSettings(...$caps);
    }

    public function assertValid(Entry $entry): void
    {
        $this->settingsOf($entry);
    }

    /**
     * @return array<value-of<self::CAPS>, int|null>
     */
    private static function capsOf(SearchLimitSettings $limits): array
    {
        return [
            'maxSearchSize' => $limits->getMaxSearchSize(),
            'maxSearchTimeLimit' => $limits->getMaxSearchTimeLimit(),
            'maxSearchPageSize' => $limits->getMaxSearchPageSize(),
            'maxSearchLookthrough' => $limits->getMaxSearchLookthrough(),
            'maxSearchPagedLookthrough' => $limits->getMaxSearchPagedLookthrough(),
            'maxSearchVlvLookthrough' => $limits->getMaxSearchVlvLookthrough(),
            'maxPagingSessions' => $limits->getMaxPagingSessions(),
            'maxLinkedValues' => $limits->getMaxLinkedValues(),
        ];
    }
}
