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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;

use function sprintf;

/**
 * The manager super-user, first stored with the configured password and governed by its own lenient policy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ManagerEntry implements SeededEntryInterface
{
    private const OBJECT_CLASS = 'freeDSxManager';

    private Dn $dn;

    public function __construct()
    {
        $this->dn = ConfigDn::Manager->dn();
    }

    public function dn(): Dn
    {
        return $this->dn;
    }

    public function settings(): array
    {
        return [AttributeTypeOid::NAME_USER_PASSWORD];
    }

    public function seed(ServerOptions $options): Entry
    {
        $entry = Entry::fromArray(
            ConfigDn::Manager->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => ['manager'],
            ],
        );
        $password = $options->getInitialSettings()->getManagerPassword();

        // With no password configured the entry is stored unable to bind until one is given to it.
        return $password === null
            ? $entry
            : $entry->set(
                AttributeTypeOid::NAME_USER_PASSWORD,
                $password,
            );
    }

    public function overridden(
        Entry $stored,
        ServerOptions $options,
    ): array {
        $initial = $options->getInitialSettings()->getManagerPassword();
        $held = $stored->get(
            AttributeTypeOid::NAME_USER_PASSWORD,
            strict: true,
        );

        return $initial === null || $held?->getValues() === [$initial]
            ? []
            : [AttributeTypeOid::NAME_USER_PASSWORD];
    }

    /**
     * @throws InvalidArgumentException when the entry is assigned a policy, which would never apply to it
     */
    public function assertValid(Entry $entry): void
    {
        if (!$entry->has(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY)) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The manager is governed only by %s.',
            ConfigDn::ManagerPolicy->value,
        ));
    }
}
