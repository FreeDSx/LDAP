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
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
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
    public const DEFAULT_POLICY = 'freeDSxPasswordDefaultPolicy';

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
            self::DEFAULT_POLICY,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        $config = $options->getPasswordConfig();

        return Entry::fromArray(
            ConfigDn::Password->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['password'],
                self::ALLOW_PRE_HASHED => [SettingValues::fromBoolean($config->isAllowPreHashedPasswords())],
                self::REPORT_ACCOUNT_LOCK => [SettingValues::fromBoolean($config->isReportAccountLock())],
                self::MAX_VALUES => [(string) $config->getMaxPasswordValues()],
                self::LAST_SUCCESS_PRECISION => [(string) $config->getLastSuccessPrecision()],
                ...($options->getInitialSettings()->getPasswordPolicy() === null
                    ? []
                    : [self::DEFAULT_POLICY => [ConfigDn::DefaultPasswordPolicy->value]]),
            ],
        );
    }

    /**
     * The policy the entry names as the default, which is read as it is needed and never carried in the options.
     *
     * @throws InvalidArgumentException when it names anything but a shared policy
     */
    public static function defaultPolicyOf(Entry $entry): ?Dn
    {
        $default = (new SettingValues($entry))->dn(self::DEFAULT_POLICY);

        if ($default === null || PolicyEntry::isShared($default)) {
            return $default;
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" must name an entry directly beneath %s.',
            self::DEFAULT_POLICY,
            ConfigDn::PasswordPolicies->value,
        ));
    }

    public function applyTo(
        ServerOptions $options,
        Entry $entry,
    ): void {
        $values = new SettingValues($entry);

        $options->getPasswordConfig()
            ->setAllowPreHashedPasswords(
                $values->boolean(self::ALLOW_PRE_HASHED) ?? PasswordConfig::DEFAULT_ALLOW_PRE_HASHED_PASSWORDS,
            )
            ->setReportAccountLock(
                $values->boolean(self::REPORT_ACCOUNT_LOCK) ?? PasswordConfig::DEFAULT_REPORT_ACCOUNT_LOCK,
            )
            ->setMaxPasswordValues(
                $values->positiveInteger(self::MAX_VALUES) ?? PasswordConfig::DEFAULT_MAX_PASSWORD_VALUES,
            )
            ->setLastSuccessPrecision(
                $values->nonNegativeInteger(self::LAST_SUCCESS_PRECISION)
                    ?? PasswordConfig::DEFAULT_LAST_SUCCESS_PRECISION,
            );
    }

    /**
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function assertValid(Entry $entry): void
    {
        $values = new SettingValues($entry);
        $values->boolean(self::ALLOW_PRE_HASHED);
        $values->boolean(self::REPORT_ACCOUNT_LOCK);
        $values->positiveInteger(self::MAX_VALUES);
        $values->nonNegativeInteger(self::LAST_SUCCESS_PRECISION);
        self::defaultPolicyOf($entry);
    }
}
