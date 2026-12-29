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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\OverriddenSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Utility\Uuid;

use function sprintf;

/**
 * Stores the configured rules of one kind once, and reports any the directory later serves otherwise.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleInitializer implements DirectoryInitializerInterface
{
    /**
     * @param list<Entry> $configured
     */
    public function __construct(
        private ConfigEntryWriter $writes,
        private ReadEntryInterface $storage,
        private RuleKindInterface $kind,
        private array $configured,
        private EventLogger $events,
    ) {}

    /**
     * @throws RuntimeException when a configured rule names an attribute the schema does not define
     * @throws InvalidArgumentException when a stored rule that may not be left out cannot be read
     */
    public function initialize(): void
    {
        if ($this->configured === []) {
            return;
        }

        if ($this->unmarkedSettings() !== null) {
            // Storing only some of the rules could let in what the others keep out.
            $this->writes->whileHolding(
                $this->kind->container()->dn(),
                $this->store(...),
            );
        }

        $this->reportOverridden();
    }

    /**
     * @throws RuntimeException
     */
    private function store(): void
    {
        // Another server starting on the same database may have stored its own by now.
        $settings = $this->unmarkedSettings();
        if ($settings === null) {
            return;
        }

        if (!$this->kind->hasStored()) {
            $this->insertConfigured();
        }

        // Keeps the configured rules out once the manager deletes the last of its own.
        $this->writes->store($settings->add(
            SeededEntryInitializer::SEEDED_SETTING,
            $this->kind->objectClass(),
        ));
    }

    /**
     * @throws RuntimeException
     */
    private function insertConfigured(): void
    {
        foreach ($this->configured as $entry) {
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
                    'The rule "%s" cannot be stored: %s',
                    $entry->getDn()->toString(),
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }

    /**
     * @return ?Entry The settings the rules are beneath, or null once the configured ones were stored or kept out.
     */
    private function unmarkedSettings(): ?Entry
    {
        $settings = $this->storage->find($this->kind->container()->dn()->normalize());
        $isMarked = $settings
            ?->get(SeededEntryInitializer::SEEDED_SETTING)
            ?->has(
                $this->kind->objectClass(),
                caseSensitive: false,
            ) === true;

        return $isMarked
            ? null
            : $settings;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function reportOverridden(): void
    {
        $served = [];

        foreach ($this->kind->stored() as $entry) {
            $served[$entry->getDn()->normalizedString()] = $entry;
        }

        foreach ($this->configured as $configured) {
            $dn = $configured->getDn();
            $entry = $served[$dn->normalizedString()] ?? new Entry($dn);
            $overridden = OverriddenSettings::between(
                $configured,
                $entry,
                $entry,
            );

            if ($overridden === []) {
                continue;
            }

            $this->events->record(
                ServerEvent::ConfigOverridden,
                [
                    EventContext::DN => $entry->getDn()->toString(),
                    EventContext::SETTINGS => $overridden,
                ],
            );
        }
    }
}
