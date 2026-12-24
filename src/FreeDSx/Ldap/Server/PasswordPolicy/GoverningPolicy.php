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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;

use function sprintf;

/**
 * A policy read from the directory, and the entry it was read from.
 *
 * @internal
 */
readonly class GoverningPolicy
{
    public function __construct(
        public Dn $dn,
        public PasswordPolicy $policy,
    ) {}

    /**
     * An entry that is not a policy fails closed rather than leaving what it was to govern ungoverned.
     *
     * @throws UnreadablePasswordPolicyException
     */
    public static function fromEntry(Entry $entry): self
    {
        try {
            self::assertPolicy($entry);

            return new self(
                $entry->getDn(),
                PasswordPolicy::fromEntry($entry),
            );
        } catch (PasswordPolicyException $e) {
            throw new UnreadablePasswordPolicyException(
                $entry->getDn(),
                $e,
            );
        }
    }

    /**
     * @throws PasswordPolicyException
     */
    private static function assertPolicy(Entry $entry): void
    {
        $isPolicy = $entry
            ->get(AttributeTypeOid::NAME_OBJECT_CLASS)
            ?->has(
                PasswordPolicyOid::NAME_PWD_POLICY,
                caseSensitive: false,
            ) === true;

        if ($isPolicy) {
            return;
        }

        throw new PasswordPolicyException(sprintf(
            'The entry "%s" is not a pwdPolicy entry.',
            $entry->getDn()->toString(),
        ));
    }
}
