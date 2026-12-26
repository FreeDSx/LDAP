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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\OverriddenSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\GoverningPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Stores the configured policy for the password settings to name as the default, only until they have named one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DefaultPolicyInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private ConfigEntryWriter $writes,
        private ReadEntryInterface $storage,
        private ?PasswordPolicy $configured,
        private DefaultPolicySource $stored,
        private EventLogger $events,
    ) {}

    /**
     * @throws InvalidArgumentException when the configured policy holds a value no stored policy can
     * @throws OperationException
     */
    public function initialize(): void
    {
        $seed = $this->configured === null
            ? null
            : self::seedOf($this->configured);
        $settings = $this->storage->find(ConfigDn::Password->dn()->normalize());

        if ($settings !== null && self::hasNamedDefault($settings)) {
            $this->reportStored();

            return;
        }

        if ($seed !== null) {
            $this->store($seed);
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function seedOf(PasswordPolicy $configured): Entry
    {
        $seed = self::entryOf($configured);
        PolicyEntry::read($seed);

        return $seed;
    }

    private function store(Entry $seed): void
    {
        $seed->set(
            AttributeTypeOid::NAME_ENTRY_UUID,
            Uuid::v4(),
        );

        try {
            $this->writes->insert($seed);
        } catch (EntryAlreadyExistsException) {
            // A policy already stored under the name was put there by the manager or an interrupted start, and is kept.
        }
    }

    /**
     * Whether the settings name a default or once did, as a manager that cleared it wants none.
     */
    private static function hasNamedDefault(Entry $settings): bool
    {
        return $settings->has(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY)
            || $settings
                ->get(SeededEntryInitializer::SEEDED_SETTING)
                ?->has(
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
                    caseSensitive: false,
                ) === true;
    }

    /**
     * Logs a default that cannot be read rather than refusing to start, as the manager can then correct it.
     *
     * @throws OperationException
     */
    private function reportStored(): void
    {
        try {
            $this->reportOverridden($this->stored->current());
        } catch (UnreadablePasswordPolicyException $e) {
            $this->events->record(
                ServerEvent::PasswordPolicyUnreadable,
                [EventContext::TARGET => [EventContext::POLICY_DN => $e->getPolicyDn()->toString()]],
                cause: $e->getPrevious(),
            );
        }
    }

    private function reportOverridden(?GoverningPolicy $served): void
    {
        // With a policy on one side only, what differs is the setting that names the default.
        if ($this->configured === null || $served === null) {
            $this->recordOverridden(
                ConfigDn::Password->dn(),
                $this->overriddenDefault($served),
            );

            return;
        }

        $this->recordOverridden(
            $served->dn,
            self::overriddenBy(
                $served->policy,
                $this->configured,
            ),
        );
    }

    /**
     * @param list<string> $overridden
     */
    private function recordOverridden(
        Dn $dn,
        array $overridden,
    ): void {
        if ($overridden === []) {
            return;
        }

        $this->events->record(
            ServerEvent::ConfigOverridden,
            [
                EventContext::DN => $dn->toString(),
                EventContext::SETTINGS => $overridden,
            ],
        );
    }

    /**
     * @return list<string>
     */
    private function overriddenDefault(?GoverningPolicy $served): array
    {
        $shipped = PasswordPolicy::standard();
        $isAskedFor = $this->configured === null
            ? $served !== null
            : self::entryOf($this->configured)->toArray() !== self::entryOf($shipped)->toArray();

        return $isAskedFor
            ? [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY]
            : [];
    }

    /**
     * @return list<string>
     */
    private static function overriddenBy(
        PasswordPolicy $served,
        PasswordPolicy $configured,
    ): array {
        return OverriddenSettings::between(
            self::entryOf($configured),
            self::entryOf(PasswordPolicy::standard()),
            self::entryOf($served),
        );
    }

    private static function entryOf(PasswordPolicy $policy): Entry
    {
        return PolicyEntry::build(
            ConfigDn::DefaultPasswordPolicy,
            $policy,
        );
    }
}
