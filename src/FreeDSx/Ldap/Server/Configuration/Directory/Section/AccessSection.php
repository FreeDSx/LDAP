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
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\ServerOptions;

/**
 * Who administers the directory, held in its own cn=shared entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessSection implements ConfigSectionInterface
{
    public const ADMINISTRATOR = 'freeDSxAccessAdministrator';

    public const ADMINISTRATOR_GROUP = 'freeDSxAccessAdministratorGroup';

    private const OBJECT_CLASS = 'freeDSxAccess';

    /**
     * Held once, since every modify the server handles is compared against it.
     */
    private Dn $dn;

    public function __construct()
    {
        $this->dn = ConfigDn::Access->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [
            self::ADMINISTRATOR,
            self::ADMINISTRATOR_GROUP,
        ];
    }

    public function seed(ServerOptions $options): Entry
    {
        return $this->entryOf(ServedSettings::ofOptions($options));
    }

    public function entryOf(ServedSettings $settings): Entry
    {
        $administrators = $settings->access->getAdministrators();
        $groups = $settings->access->getAdministratorGroups();

        return Entry::fromArray(
            ConfigDn::Access->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['access'],
                ...($administrators === [] ? [] : [self::ADMINISTRATOR => $administrators]),
                ...($groups === [] ? [] : [self::ADMINISTRATOR_GROUP => $groups]),
            ],
        );
    }

    public function storedOver(
        ServedSettings $settings,
        Entry $entry,
    ): ServedSettings {
        return $settings->with(access: $this->settingsOf($entry));
    }

    /**
     * Storing no administrators leaves the directory with none, apart from the manager.
     *
     * @throws InvalidArgumentException when the entry holds a value the section does not accept
     */
    public function settingsOf(Entry $entry): AccessSettings
    {
        $values = new SettingValues($entry);

        return new AccessSettings(
            $values->dnValues(self::ADMINISTRATOR),
            $values->dnValues(self::ADMINISTRATOR_GROUP),
        );
    }

    public function assertValid(Entry $entry): void
    {
        $this->settingsOf($entry);
    }
}
