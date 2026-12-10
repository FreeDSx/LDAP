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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\ServerOptions;

use function array_filter;
use function array_values;

/**
 * Stores each seeded entry's settings from the configured options once, and warns when they later differ.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SeededEntryInitializer implements DirectoryInitializerInterface
{
    /**
     * The attribute naming each setting an entry was seeded with, telling one a newer version adds from one removed.
     */
    public const SEEDED_SETTING = 'freeDSxConfigSeededSetting';

    /**
     * @param list<SeededEntryInterface> $entries
     */
    public function __construct(
        private WriteEntryInterface $writes,
        private ReadEntryInterface $storage,
        private array $entries,
        private ServerOptions $options,
        private EventLogger $events,
    ) {}

    /**
     * @throws InvalidArgumentException when a stored entry holds a value it does not accept
     */
    public function initialize(): void
    {
        try {
            foreach ($this->entries as $entry) {
                $this->seed($entry);
            }
        } finally {
            $this->drainWrites();
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function seed(SeededEntryInterface $entry): void
    {
        $seed = $entry->seed($this->options);
        $held = self::held(
            $entry->settings(),
            $seed,
        );
        $inserted = (clone $seed)->set(
            AttributeTypeOid::NAME_ENTRY_UUID,
            Uuid::v4(),
        );

        if ($held !== []) {
            $inserted->set(
                self::SEEDED_SETTING,
                ...$held,
            );
        }

        try {
            $this->writes->insert($inserted);
        } catch (EntryAlreadyExistsException) {
            $this->reconcile(
                $entry,
                $seed,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function reconcile(
        SeededEntryInterface $entry,
        Entry $seed,
    ): void {
        $stored = $this->storage->find($entry->dn()->normalize());

        if ($stored === null) {
            return;
        }

        $this->seedNewSettings(
            $entry,
            $seed,
            $stored,
        );
        $this->warnWhenOverridden(
            $entry,
            $stored,
        );
    }

    /**
     * Stores each setting the entry was never seeded with, leaving out one a manager removed since.
     */
    private function seedNewSettings(
        SeededEntryInterface $entry,
        Entry $seed,
        Entry $stored,
    ): void {
        $newSettings = self::unseeded(
            $entry->settings(),
            $stored,
        );

        foreach ($newSettings as $setting) {
            $value = $seed->get($setting);

            // A value already there was set by the manager while the setting went unmarked, and is kept.
            if ($value !== null && !$stored->has($setting)) {
                $stored->set($value);
            }
        }
        $marked = self::held(
            $newSettings,
            $stored,
        );

        if ($marked === []) {
            return;
        }

        $stored->add(
            self::SEEDED_SETTING,
            ...$marked,
        );
        $this->writes->store($stored);
    }

    /**
     * The settings the entry holds a value for, as a setting with none stays unmarked until one is configured.
     *
     * @param list<string> $settings
     * @return list<string>
     */
    private static function held(
        array $settings,
        Entry $entry,
    ): array {
        return array_values(array_filter(
            $settings,
            static fn(string $setting): bool => $entry->has($setting),
        ));
    }

    /**
     * @param list<string> $settings
     * @return list<string>
     */
    private static function unseeded(
        array $settings,
        Entry $stored,
    ): array {
        $seeded = $stored->get(self::SEEDED_SETTING);

        return array_values(array_filter(
            $settings,
            static fn(string $setting): bool => $seeded?->has(
                $setting,
                false,
            ) !== true,
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private function warnWhenOverridden(
        SeededEntryInterface $entry,
        Entry $stored,
    ): void {
        if (!$entry->isOverridden($stored, $this->options)) {
            return;
        }

        $this->events->record(
            ServerEvent::ConfigOverridden,
            [EventContext::DN => $entry->dn()->toString()],
        );
    }

    private function drainWrites(): void
    {
        if ($this->writes instanceof DrainableWritesInterface) {
            $this->writes->drainWrites();
        }
    }
}
