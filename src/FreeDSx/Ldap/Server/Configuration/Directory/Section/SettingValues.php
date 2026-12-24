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

use function array_pop;
use function count;
use function filter_var;
use function implode;
use function sprintf;
use function strtolower;
use function strtoupper;

use const FILTER_VALIDATE_INT;

/**
 * Reads a section's single-valued settings from its entry, each null when the entry holds none.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SettingValues
{
    private const BOOLEAN_TRUE = 'TRUE';

    private const BOOLEAN_FALSE = 'FALSE';

    public function __construct(private Entry $entry) {}

    /**
     * The value a boolean setting is stored as.
     */
    public static function fromBoolean(bool $value): string
    {
        return $value
            ? self::BOOLEAN_TRUE
            : self::BOOLEAN_FALSE;
    }

    /**
     * @throws InvalidArgumentException when the attribute holds anything but TRUE or FALSE
     */
    public function boolean(string $attribute): ?bool
    {
        $accepted = self::BOOLEAN_TRUE . ' or ' . self::BOOLEAN_FALSE;
        $value = $this->single(
            $attribute,
            $accepted,
        );

        return match ($value === null ? null : strtoupper($value)) {
            null => null,
            self::BOOLEAN_TRUE => true,
            self::BOOLEAN_FALSE => false,
            default => self::refuse(
                $attribute,
                $accepted,
            ),
        };
    }

    /**
     * @return non-negative-int|null
     *
     * @throws InvalidArgumentException when the attribute holds anything but one whole number of zero or more
     */
    public function nonNegativeInteger(string $attribute): ?int
    {
        /** @var non-negative-int|null $value */
        $value = $this->integer(
            $attribute,
            0,
            'one whole number of zero or more',
        );

        return $value;
    }

    /**
     * @return positive-int|null
     *
     * @throws InvalidArgumentException when the attribute holds anything but one whole number of one or more
     */
    public function positiveInteger(string $attribute): ?int
    {
        /** @var positive-int|null $value */
        $value = $this->integer(
            $attribute,
            1,
            'one whole number of one or more',
        );

        return $value;
    }

    /**
     * @throws InvalidArgumentException when the attribute holds anything but one DN
     */
    public function dn(string $attribute): ?Dn
    {
        $accepted = 'one DN';
        $value = $this->single(
            $attribute,
            $accepted,
        );

        return match (true) {
            $value === null => null,
            Dn::isValid($value) => new Dn($value),
            default => self::refuse(
                $attribute,
                $accepted,
            ),
        };
    }

    /**
     * The word as the list spells it, matched whatever its case.
     *
     * @param non-empty-list<string> $words
     *
     * @throws InvalidArgumentException when the attribute holds anything but one of the words
     */
    public function word(
        string $attribute,
        array $words,
    ): ?string {
        $accepted = 'one of ' . self::describe($words);
        $value = $this->single(
            $attribute,
            $accepted,
        );

        if ($value === null) {
            return null;
        }

        $lowered = strtolower($value);
        foreach ($words as $word) {
            if (strtolower($word) === $lowered) {
                return $word;
            }
        }

        self::refuse(
            $attribute,
            $accepted,
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private function integer(
        string $attribute,
        int $minimum,
        string $accepted,
    ): ?int {
        $value = $this->single(
            $attribute,
            $accepted,
        );

        if ($value === null) {
            return null;
        }

        $integer = filter_var(
            $value,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => $minimum]],
        );

        return $integer === false
            ? self::refuse(
                $attribute,
                $accepted,
            )
            : $integer;
    }

    /**
     * @throws InvalidArgumentException when the attribute holds more than one value
     */
    private function single(
        string $attribute,
        string $accepted,
    ): ?string {
        $values = $this->entry->get(
            $attribute,
            strict: true,
        )?->getValues() ?? [];

        if ($values === []) {
            return null;
        }
        if (count($values) === 1) {
            return $values[0];
        }

        self::refuse(
            $attribute,
            $accepted,
        );
    }

    /**
     * @param non-empty-list<string> $words
     */
    private static function describe(array $words): string
    {
        $last = array_pop($words);

        return $words === []
            ? $last
            : implode(
                ', ',
                $words,
            ) . ' or ' . $last;
    }

    /**
     * A refusal leaves the value out and never repeats what was written.
     *
     * @throws InvalidArgumentException
     */
    private static function refuse(
        string $attribute,
        string $accepted,
    ): never {
        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" must hold %s.',
            $attribute,
            $accepted,
        ));
    }
}
