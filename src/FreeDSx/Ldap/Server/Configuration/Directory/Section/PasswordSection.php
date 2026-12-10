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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryUuid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Password write and bind-refusal settings held in cn=password,cn=config, each absent one taking its default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordSection implements ConfigSectionInterface
{
    public const DN = 'cn=password,' . NamingContextRegistry::CONFIG_SUFFIX;

    private const OBJECT_CLASS = 'freeDSxPassword';

    private const ALLOW_PRE_HASHED = 'freeDSxPasswordAllowPreHashed';

    private const REPORT_ACCOUNT_LOCK = 'freeDSxPasswordReportAccountLock';

    private const MAX_VALUES = 'freeDSxPasswordMaxValues';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = new Dn(self::DN);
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
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        $config = $options->getPasswordConfig();

        return Entry::fromArray(
            self::DN,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['password'],
                AttributeTypeOid::NAME_ENTRY_UUID => [ConfigEntryUuid::Password->value],
                self::ALLOW_PRE_HASHED => [SettingValues::fromBoolean($config->isAllowPreHashedPasswords())],
                self::REPORT_ACCOUNT_LOCK => [SettingValues::fromBoolean($config->isReportAccountLock())],
                self::MAX_VALUES => [(string) $config->getMaxPasswordValues()],
            ],
        );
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
    }
}
