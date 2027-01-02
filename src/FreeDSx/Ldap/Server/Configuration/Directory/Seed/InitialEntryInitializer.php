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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Utility\Uuid;

use function array_combine;
use function array_map;
use function sprintf;

/**
 * Stores the configured entries of one kind once, and reports any the directory later serves otherwise.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class InitialEntryInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private ConfigEntryWriter $writes,
        private ReadEntryInterface $storage,
        private InitialEntryKindInterface $kind,
        private EventLogger $events,
    ) {}

    /**
     * @throws RuntimeException when a configured entry is not one the server can use
     * @throws InvalidArgumentException when a stored one that may not be left out cannot be read
     */
    public function initialize(): void
    {
        if ($this->isYetToStore()) {
            // Storing only some of the access rules could let in what the others keep out.
            $this->writes->whileHolding(
                $this->kind->container()->dn(),
                $this->store(...),
            );
        }

        try {
            $configured = $this->kind->configured();
        } catch (UnreadableEntryException $e) {
            // A file the configured ones came from may be gone after the first start.
            $this->recordOverridden(
                $e->dn,
                [],
                $e,
            );

            return;
        }

        $this->reportOverridden($configured);
    }

    /**
     * Whether the configured entries were neither stored nor kept out by an earlier start.
     *
     * @throws UnreadableEntryException when a configured entry cannot be loaded
     */
    public function isYetToStore(): bool
    {
        if ($this->unmarkedContainer() === null) {
            return false;
        }

        // A later start must not store the defaults that this one leaves out.
        return $this->kind->configured() !== []
            || $this->kind->defaults() !== [];
    }

    /**
     * Whether an earlier start stored the configured entries of a kind or kept them out.
     */
    public static function isMarked(
        Entry $container,
        string $objectClass,
    ): bool {
        return $container
            ->get(SeededEntryInitializer::SEEDED_SETTING)
            ?->has(
                $objectClass,
                caseSensitive: false,
            ) === true;
    }

    /**
     * @throws RuntimeException
     */
    private function store(): void
    {
        // Another server starting on the same database may have stored its own by now.
        $container = $this->unmarkedContainer();
        if ($container === null) {
            return;
        }

        if (!$this->kind->hasStored()) {
            $this->insertConfigured();
        }

        // Keeps the configured ones out once the manager deletes the last of its own.
        $this->writes->store($container->add(
            SeededEntryInitializer::SEEDED_SETTING,
            $this->kind->objectClass(),
        ));
    }

    /**
     * @throws RuntimeException
     */
    private function insertConfigured(): void
    {
        foreach ($this->kind->configured() as $entry) {
            $this->assertValid($entry);
            $this->writes->insert((clone $entry)->set(
                AttributeTypeOid::NAME_ENTRY_UUID,
                Uuid::v4(),
            ));
        }
    }

    /**
     * @throws RuntimeException
     */
    private function assertValid(Entry $entry): void
    {
        try {
            $this->kind->assertValid($entry);
        } catch (OperationException $e) {
            throw new RuntimeException(
                sprintf(
                    'The entry "%s" cannot be stored: %s',
                    $entry->getDn()->toString(),
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }

    /**
     * @return ?Entry The entry they are stored beneath, or null once the configured ones were stored or kept out.
     */
    private function unmarkedContainer(): ?Entry
    {
        $container = $this->storage->find($this->kind->container()->dn()->normalize());

        if ($container === null) {
            return null;
        }

        $isMarked = self::isMarked(
            $container,
            $this->kind->objectClass(),
        );

        return $isMarked
            ? null
            : $container;
    }

    /**
     * @param list<Entry> $configuredEntries
     *
     * @throws InvalidArgumentException
     */
    private function reportOverridden(array $configuredEntries): void
    {
        $configured = self::byDn($configuredEntries);
        $defaults = self::byDn($this->kind->defaults());
        $compared = $configured + $defaults;

        if ($compared === []) {
            return;
        }
        $stored = self::byDn($this->kind->stored());

        foreach ($compared as $key => $entry) {
            $none = new Entry($entry->getDn());
            $served = $stored[$key] ?? $none;
            $overridden = OverriddenSettings::between(
                $configured[$key] ?? $none,
                $defaults[$key] ?? $served,
                $served,
            );

            if ($overridden !== []) {
                $this->recordOverridden(
                    $served->getDn(),
                    $overridden,
                );
            }
        }
    }

    /**
     * @param list<Entry> $entries
     *
     * @return array<string, Entry>
     */
    private static function byDn(array $entries): array
    {
        return array_combine(
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->normalizedString(),
                $entries,
            ),
            $entries,
        );
    }

    /**
     * @param list<string> $settings
     */
    private function recordOverridden(
        Dn $dn,
        array $settings,
        ?UnreadableEntryException $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::ConfigOverridden,
            [
                EventContext::DN => $dn->toString(),
                EventContext::SETTINGS => $settings,
            ],
            cause: $cause,
        );
    }
}
