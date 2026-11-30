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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Decision;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;

/**
 * Bookkeeping deltas a password-policy decision makes to an account's operational attributes.
 */
final readonly class OperationalChanges
{
    /**
     * @param list<Change> $changes
     */
    public function __construct(public array $changes = []) {}

    public static function none(): self
    {
        return new self();
    }

    public static function of(Change ...$changes): self
    {
        return new self(array_values($changes));
    }

    public function isEmpty(): bool
    {
        return $this->changes === [];
    }

    /**
     * The changes with the given instants left out of any replace of the attribute.
     *
     * @param list<DateTimeImmutable> $times
     */
    public function withoutTimes(
        string $attribute,
        array $times,
    ): self {
        $dropped = array_flip(array_map(
            GeneralizedTime::formatWithFraction(...),
            $times,
        ));
        $name = Attribute::normalizeName($attribute);

        return new self(array_map(
            static fn(Change $change): Change => self::withoutInstants(
                $change,
                $name,
                $dropped,
            ),
            $this->changes,
        ));
    }

    /**
     * @param array<string, int> $dropped
     */
    private static function withoutInstants(
        Change $change,
        string $name,
        array $dropped,
    ): Change {
        if (!$change->isReplace() || Attribute::normalizeName($change->getAttribute()->getName()) !== $name) {
            return $change;
        }

        return Change::replace(
            $change->getAttribute()->getName(),
            ...array_values(array_filter(
                $change->getAttribute()->getValues(),
                static fn(string $value): bool => !isset($dropped[self::instantKey($value)]),
            )),
        );
    }

    /**
     * One key for every spelling of the same instant.
     */
    private static function instantKey(string $value): string
    {
        return GeneralizedTime::formatWithFraction(GeneralizedTime::parse($value));
    }
}
