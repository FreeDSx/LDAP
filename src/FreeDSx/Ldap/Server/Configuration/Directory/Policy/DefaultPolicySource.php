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
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\PasswordPolicy\GoverningPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;

/**
 * The default password policy, read on each use so a change to it reaches connections already open.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DefaultPolicySource
{
    /**
     * @param ?PasswordPolicy $initial What applies until the server first stores its password settings.
     */
    public function __construct(
        private ReadBackendInterface $backend,
        private ?PasswordPolicy $initial = null,
    ) {}

    /**
     * @throws UnreadablePasswordPolicyException when the default names an entry that is missing or not a policy
     * @throws OperationException
     */
    public function current(): ?GoverningPolicy
    {
        $settings = $this->backend->get(ConfigDn::Password->dn());
        if ($settings === null) {
            return $this->beforeStored();
        }

        $default = self::defaultOf($settings);
        if ($default === null) {
            return null;
        }

        return GoverningPolicy::fromEntry(
            $this->backend->get($default) ?? throw new UnreadablePasswordPolicyException(
                $default,
                new InvalidArgumentException('The entry of the default password policy does not exist.'),
            ),
        );
    }

    private function beforeStored(): ?GoverningPolicy
    {
        return $this->initial === null
            ? null
            : new GoverningPolicy(
                ConfigDn::DefaultPasswordPolicy->dn(),
                $this->initial,
            );
    }

    /**
     * @throws UnreadablePasswordPolicyException
     */
    private static function defaultOf(Entry $settings): ?Dn
    {
        try {
            return PasswordSection::defaultPolicyOf($settings);
        } catch (InvalidArgumentException $e) {
            throw new UnreadablePasswordPolicyException(
                $settings->getDn(),
                $e,
            );
        }
    }
}
