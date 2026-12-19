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

namespace FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;

/**
 * Reads the values of an entry's password policy operational attributes.
 *
 * @internal
 */
readonly class StateAttributes
{
    public function __construct(private Entry $entry) {}

    /**
     * Only the untagged attribute holds the state, as an attribute option names a separate attribute.
     *
     * @return list<string>
     */
    public function values(string $name): array
    {
        return array_values($this->entry->get(
            $name,
            true,
        )?->getValues() ?? []);
    }

    /**
     * @throws PasswordPolicyException when the value is not a GeneralizedTime.
     */
    public function time(string $name): ?DateTimeImmutable
    {
        $raw = $this->values($name)[0] ?? null;

        if ($raw === null) {
            return null;
        }

        return $this->toTime(
            $raw,
            $name,
        );
    }

    /**
     * A value that does not parse counts as absent.
     */
    public function lenientTime(string $name): ?DateTimeImmutable
    {
        $raw = $this->values($name)[0] ?? null;

        if ($raw === null) {
            return null;
        }

        try {
            return GeneralizedTime::parse($raw);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /**
     * @return list<DateTimeImmutable>
     * @throws PasswordPolicyException when a value is not a GeneralizedTime.
     */
    public function times(string $name): array
    {
        return array_map(
            fn(string $raw): DateTimeImmutable => $this->toTime(
                $raw,
                $name,
            ),
            $this->values($name),
        );
    }

    /**
     * @throws PasswordPolicyException when the value is neither TRUE nor FALSE.
     */
    public function boolean(string $name): ?bool
    {
        $raw = $this->values($name)[0] ?? null;

        if ($raw === null) {
            return null;
        }

        return match (strtoupper($raw)) {
            'TRUE' => true,
            'FALSE' => false,
            default => throw new PasswordPolicyException(sprintf(
                'Entry "%s" has a non-boolean value for %s.',
                $this->entry->getDn()->toString(),
                $name,
            )),
        };
    }

    public function dn(string $name): ?Dn
    {
        $raw = $this->values($name)[0] ?? null;

        if ($raw === null || $raw === '') {
            return null;
        }

        return new Dn($raw);
    }

    /**
     * @throws PasswordPolicyException when the value is not a GeneralizedTime.
     */
    public function toTime(
        string $raw,
        string $name,
    ): DateTimeImmutable {
        try {
            return GeneralizedTime::parse($raw);
        } catch (InvalidArgumentException $cause) {
            throw new PasswordPolicyException(
                sprintf(
                    'Entry "%s" has a non-GeneralizedTime value for %s.',
                    $this->entry->getDn()->toString(),
                    $name,
                ),
                previous: $cause,
            );
        }
    }
}
