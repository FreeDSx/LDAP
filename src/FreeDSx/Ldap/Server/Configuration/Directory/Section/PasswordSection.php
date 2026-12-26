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
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

use function sprintf;

/**
 * Password write and bind settings held in their own cn=shared entry, each absent one taking its default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordSection implements ConfigSectionInterface
{
    private const OBJECT_CLASS = 'freeDSxPassword';

    private const ALLOW_PRE_HASHED = 'freeDSxPasswordAllowPreHashed';

    private const REPORT_ACCOUNT_LOCK = 'freeDSxPasswordReportAccountLock';

    private const MAX_VALUES = 'freeDSxPasswordMaxValues';

    private const LAST_SUCCESS_PRECISION = 'freeDSxPasswordLastSuccessPrecision';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = ConfigDn::Password->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            self::ALLOW_PRE_HASHED,
            self::REPORT_ACCOUNT_LOCK,
            self::MAX_VALUES,
            self::LAST_SUCCESS_PRECISION,
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        $entry = $this->entryOf(ServedSettings::ofOptions($options));

        return $options->getInitialSettings()->getPasswordPolicy() === null
            ? $entry
            : $entry->set(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
                ConfigDn::DefaultPasswordPolicy->value,
            );
    }

    /**
     * Leaves out the default policy, which the entry names but the settings never carry.
     */
    public function entryOf(ServedSettings $settings): Entry
    {
        $passwords = $settings->passwords;

        return Entry::fromArray(
            ConfigDn::Password->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['password'],
                self::ALLOW_PRE_HASHED => [SettingValues::fromBoolean($passwords->isAllowPreHashedPasswords())],
                self::REPORT_ACCOUNT_LOCK => [SettingValues::fromBoolean($passwords->isReportAccountLock())],
                self::MAX_VALUES => [(string) $passwords->getMaxPasswordValues()],
                self::LAST_SUCCESS_PRECISION => [(string) $passwords->getLastSuccessPrecision()],
            ],
        );
    }

    /**
     * The policy the entry names as the default, which is read as it is needed and never carried in the settings.
     *
     * @throws InvalidArgumentException when it names anything but a shared policy
     */
    public static function defaultPolicyOf(Entry $entry): ?Dn
    {
        $default = (new SettingValues($entry))->dn(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY);

        if ($default === null || PolicyEntry::isShared($default)) {
            return $default;
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" must name an entry directly beneath %s.',
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
            ConfigDn::PasswordPolicies->value,
        ));
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(passwords: $this->settingsOf($entry));
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function settingsOf(Entry $entry): PasswordSettings
    {
        $values = new SettingValues($entry);
        $defaults = new PasswordSettings();

        return new PasswordSettings(
            allowPreHashedPasswords: $values->boolean(self::ALLOW_PRE_HASHED)
                ?? $defaults->isAllowPreHashedPasswords(),
            reportAccountLock: $values->boolean(self::REPORT_ACCOUNT_LOCK) ?? $defaults->isReportAccountLock(),
            maxPasswordValues: $values->positiveInteger(self::MAX_VALUES) ?? $defaults->getMaxPasswordValues(),
            lastSuccessPrecision: $values->nonNegativeInteger(self::LAST_SUCCESS_PRECISION)
                ?? $defaults->getLastSuccessPrecision(),
        );
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function assertValid(Entry $entry): void
    {
        $this->settingsOf($entry);
        self::defaultPolicyOf($entry);
    }
}
