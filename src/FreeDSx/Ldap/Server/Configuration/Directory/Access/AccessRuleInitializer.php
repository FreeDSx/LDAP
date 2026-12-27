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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Exception\UnreadableAccessRuleException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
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
 * Stores the configured access rules once, and reports any the directory later serves otherwise.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleInitializer implements DirectoryInitializerInterface
{
    /**
     * @param list<StoredAccessRule> $configured
     */
    public function __construct(
        private ConfigEntryWriter $writes,
        private ReadEntryInterface $storage,
        private StoredAccessRules $stored,
        private AccessRuleRegistrations $registrations,
        private array $configured,
        private EventLogger $events,
    ) {}

    /**
     * @throws RuntimeException when a configured rule names an attribute the schema does not define
     * @throws UnreadableAccessRuleException when a stored rule that may be a deny cannot be read
     */
    public function initialize(): void
    {
        if ($this->configured === []) {
            return;
        }

        if ($this->unmarkedSettings() !== null) {
            // An allow stored without its deny would let in what the deny keeps out.
            $this->writes->whileHolding(
                ConfigDn::Access->dn(),
                $this->store(...),
            );
        }

        $this->reportOverridden($this->stored->read());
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

        if ($this->stored->read()->isEmpty()) {
            $this->insertConfigured();
        }

        // Keeps the configured rules out once the manager deletes the last of its own.
        $this->writes->store($settings->add(
            SeededEntryInitializer::SEEDED_SETTING,
            AccessRuleEntry::OBJECT_CLASS,
        ));
    }

    /**
     * @throws RuntimeException
     */
    private function insertConfigured(): void
    {
        foreach ($this->configured as $rule) {
            $entry = AccessRuleEntry::build($rule);
            $this->assertValid(
                $rule,
                $entry,
            );
            $this->writes->insert($entry->set(
                AttributeTypeOid::NAME_ENTRY_UUID,
                Uuid::v4(),
            ));
        }
    }

    /**
     * @throws RuntimeException
     */
    private function assertValid(
        StoredAccessRule $rule,
        Entry $entry,
    ): void {
        try {
            $this->registrations->assertValid($entry);
        } catch (OperationException $e) {
            throw new RuntimeException(
                sprintf(
                    'The access rule "%s" cannot be stored: %s',
                    $rule->name,
                    $e->getMessage(),
                ),
                previous: $e,
            );
        }
    }

    /**
     * @return ?Entry The access settings, or null once the configured rules were stored or kept out.
     */
    private function unmarkedSettings(): ?Entry
    {
        $settings = $this->storage->find(ConfigDn::Access->dn()->normalize());
        $isMarked = $settings
            ?->get(SeededEntryInitializer::SEEDED_SETTING)
            ?->has(
                AccessRuleEntry::OBJECT_CLASS,
                caseSensitive: false,
            ) === true;

        return $isMarked
            ? null
            : $settings;
    }

    private function reportOverridden(ReadAccessRules $stored): void
    {
        $served = [];

        foreach ($stored->rules as $rule) {
            $served[self::keyOf($rule)] = AccessRuleEntry::build($rule);
        }

        foreach ($this->configured as $rule) {
            $entry = $served[self::keyOf($rule)] ?? new Entry(AccessRuleEntry::dnOf($rule));
            $overridden = OverriddenSettings::between(
                AccessRuleEntry::build($rule),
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

    private static function keyOf(StoredAccessRule $rule): string
    {
        return AccessRuleEntry::dnOf($rule)
            ->normalize()
            ->toString();
    }
}
