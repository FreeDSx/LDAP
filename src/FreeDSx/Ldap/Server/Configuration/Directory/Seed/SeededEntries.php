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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;

use function array_diff;
use function array_filter;
use function array_values;
use function sprintf;
use function strcasecmp;

/**
 * The entries the server seeds, each one a modify may change and no write may add, delete or rename.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SeededEntries
{
    /**
     * @param list<SeededEntryInterface> $entries Parent-first and before any entry linking to them.
     */
    public function __construct(private array $entries = []) {}

    /**
     * @return list<SeededEntryInterface>
     */
    public function all(): array
    {
        return $this->entries;
    }

    public function isSeededEntry(Dn $dn): bool
    {
        foreach ($this->entries as $entry) {
            if ($entry->dn()->equals($dn)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Marks each setting a change names as seeded, keeping a later start from storing a configured value over it.
     *
     * @param list<Change> $changes
     */
    public function markChangedSettings(
        Entry $updated,
        array $changes,
    ): void {
        $changed = array_values(array_filter(
            $this->settingsOf($updated->getDn()),
            static fn(string $setting): bool => self::isChanged(
                $setting,
                $changes,
            ),
        ));
        $marked = $updated->get(SeededEntryInitializer::SEEDED_SETTING)?->getValues() ?? [];
        $unmarked = array_values(array_diff(
            $changed,
            $marked,
        ));

        if ($unmarked === []) {
            return;
        }

        $updated->add(
            SeededEntryInitializer::SEEDED_SETTING,
            ...$unmarked,
        );
    }

    /**
     * Refuses a change that leaves a seeded entry holding a value it does not accept.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $updated): void
    {
        foreach ($this->entries as $entry) {
            if (!$entry->dn()->equals($updated->getDn())) {
                continue;
            }
            self::assertSettingsUntagged(
                $entry,
                $updated,
            );

            try {
                $entry->assertValid($updated);
            } catch (InvalidArgumentException $e) {
                throw new OperationException(
                    $e->getMessage(),
                    ResultCode::CONSTRAINT_VIOLATION,
                );
            }
        }
    }

    /**
     * A setting under an option would be checked and served apart from the untagged value the server reads.
     *
     * @throws OperationException
     */
    private static function assertSettingsUntagged(
        SeededEntryInterface $entry,
        Entry $updated,
    ): void {
        foreach ($updated->getAttributes() as $attribute) {
            if (!$attribute->hasOptions() || !self::isSetting($entry, $attribute->getName())) {
                continue;
            }

            throw new OperationException(
                sprintf(
                    'The setting "%s" cannot carry options.',
                    $attribute->getName(),
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    private static function isSetting(
        SeededEntryInterface $entry,
        string $name,
    ): bool {
        foreach ($entry->settings() as $setting) {
            if (strcasecmp($setting, $name) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function settingsOf(Dn $dn): array
    {
        foreach ($this->entries as $entry) {
            if ($entry->dn()->equals($dn)) {
                return $entry->settings();
            }
        }

        return [];
    }

    /**
     * @param list<Change> $changes
     */
    private static function isChanged(
        string $setting,
        array $changes,
    ): bool {
        foreach ($changes as $change) {
            if (strcasecmp($change->getAttribute()->getName(), $setting) === 0) {
                return true;
            }
        }

        return false;
    }
}
