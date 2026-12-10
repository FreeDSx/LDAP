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

namespace FreeDSx\Ldap\Entry;

use ArrayIterator;
use Countable;
use FreeDSx\Ldap\Schema\Text;
use IteratorAggregate;
use Stringable;
use Traversable;

use function array_count_values;
use function array_keys;
use function array_shift;
use function array_values;
use function count;
use function explode;
use function implode;
use function str_replace;
use function strtok;
use function strtolower;
use function str_contains;

/**
 * Represents an entry attribute and any values.
 *
 * @api
 *
 * @implements IteratorAggregate<int|string, string>
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Attribute implements IteratorAggregate, Countable, Stringable
{
    use EscapeTrait;

    /**
     * Longest attribute type allowed.
     *
     * The backend keys on these, and they should have a sane limit.
     */
    public const MAX_TYPE_LENGTH = 512;

    private const ESCAPE_MAP = [
        '\\' => '\5c',
        '*' => '\2a',
        '(' => '\28',
        ')' => '\29',
        "\x00" => '\00',
    ];

    private ?string $lcAttribute = null;

    /**
     * @var array<int|string, string>
     */
    private array $values;

    private ?Options $options = null;

    public function __construct(
        private string $attribute,
        string ...$values,
    ) {
        $this->values = $values;
    }

    /**
     * Clone the mutable options so a copied attribute is fully isolated from the original.
     */
    public function __clone()
    {
        if ($this->options !== null) {
            $this->options = clone $this->options;
        }
    }

    public function __toString(): string
    {
        return implode(', ', $this->values);
    }

    /**
     * @param string[] $values
     */
    public static function fromArray(
        string $attribute,
        array $values,
    ): self {
        $attr = new self($attribute);
        $attr->values = $values;

        return $attr;
    }

    /**
     * Add a value, or values, to the attribute.
     */
    public function add(string ...$values): self
    {
        foreach ($values as $value) {
            $this->values[] = $value;
        }

        return $this;
    }

    /**
     * Check if the attribute has a specific value.
     */
    public function has(
        string $value,
        bool $caseSensitive = true,
    ): bool {
        if ($caseSensitive) {
            return in_array(
                $value,
                $this->values,
                true,
            );
        }

        foreach ($this->values as $existing) {
            if (strcasecmp($existing, $value) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Remove a specific value, or values, from an attribute.
     */
    public function remove(string ...$values): self
    {
        return $this->removeValues($values);
    }

    /**
     * Remove all values specified from the attribute. Optionally, specify if the values should be removed in a
     * case-sensitive manner.
     *
     * @param string[] $values
     */
    public function removeValues(
        array $values,
        bool $caseSensitive = true,
    ): self {
        if ($values === []) {
            return $this;
        }

        $this->values = $caseSensitive
            ? $this->withoutOneOfEach($values)
            : $this->withoutAnyCaseOf($values);

        return $this;
    }

    /**
     * Resets the values to any empty array.
     */
    public function reset(): self
    {
        $this->values = [];

        return $this;
    }

    /**
     * Set the values for the attribute.
     */
    public function set(string ...$values): self
    {
        $this->values = $values;

        return $this;
    }

    /**
     * The lowercased type portion of an attribute description, for matching a raw description against a name.
     */
    public static function normalizeName(string $description): string
    {
        return strtolower((string) strtok($description, ';'));
    }

    /**
     * Whether a description matches the RFC 4512 2.5 grammar:
     *
     *   attributedescription = attributetype options
     *   attributetype        = oid            ; descr / numericoid
     *   options              = *( ";" option )
     *   option               = 1*keychar
     *
     * The D modifier matters: without it a trailing newline slips past the whitelist and into an identifier.
     */
    public static function isValidDescription(string $description): bool
    {
        return preg_match(
            '/^([a-z][a-z0-9-]*|\d+(\.\d+)+)(;[a-z0-9-]+)*$/D',
            strtolower($description),
        ) === 1;
    }

    /**
     * Is it within the length bound and ASCII (as RFC 4512 2.5 requires)?
     */
    public static function isStorableType(string $type): bool
    {
        return strlen($type) <= self::MAX_TYPE_LENGTH
            && Text::isPrintableAscii($type);
    }

    /**
     * Gets the name (AttributeType) portion of the AttributeDescription, which excludes the options.
     */
    public function getName(): string
    {
        if ($this->hasNoOptionsToParse()) {
            return $this->attribute;
        }
        $this->options();

        return $this->attribute;
    }

    /**
     * Gets the full AttributeDescription (RFC 4512, 2.5), which contains the attribute type (name) and options.
     */
    public function getDescription(): string
    {
        // Until its options are parsed, the attribute still holds the whole description it was given.
        if ($this->options === null || $this->options->count() === 0) {
            return $this->attribute;
        }

        return $this->attribute . ';' . $this->options->toString();
    }

    /**
     * Gets any values associated with the attribute.
     *
     * @return string[]
     */
    public function getValues(): array
    {
        return $this->values;
    }

    /**
     * Retrieve the first value of the attribute.
     */
    public function firstValue(): ?string
    {
        return $this->values[0] ?? null;
    }

    /**
     * Retrieve the last value of the attribute.
     */
    public function lastValue(): ?string
    {
        $last = end($this->values);
        reset($this->values);

        return $last === false
            ? null
            : $last;
    }

    /**
     * Gets the options within the AttributeDescription (semicolon separated list of options).
     */
    public function getOptions(): Options
    {
        return $this->options();
    }

    public function hasOptions(): bool
    {
        if ($this->hasNoOptionsToParse()) {
            return false;
        }

        return $this->options()->count() > 0;
    }

    /**
     * {@inheritDoc}
     */
    public function getIterator(): Traversable
    {
        return new ArrayIterator($this->values);
    }

    /**
     * {@inheritDoc}
     */
    public function count(): int
    {
        return count($this->values);
    }

    /**
     * @param bool $strict If set to true, then options must also match.
     */
    public function equals(
        Attribute $attribute,
        bool $strict = false,
    ): bool {
        $nameMatches = $this->lowercaseName() === $attribute->lowercaseName();

        // Only the name is checked by default; strict mode or explicit options on the target require matching options.
        if ($strict || $attribute->hasOptions()) {
            return $nameMatches
                && $this->sortedLowercaseOptions() === $attribute->sortedLowercaseOptions();
        }

        return $nameMatches;
    }

    /**
     * Escape a raw attribute value for a filter.
     *
     * Note: This includes text that already looks escaped.
     */
    public static function escape(string $value): string
    {
        $value = str_replace(array_keys(self::ESCAPE_MAP), array_values(self::ESCAPE_MAP), $value);

        return self::escapeNonPrintable($value);
    }

    private function lowercaseName(): string
    {
        if ($this->lcAttribute !== null) {
            return $this->lcAttribute;
        }

        return $this->lcAttribute = strtolower($this->getName());
    }

    private function sortedLowercaseOptions(): string
    {
        if ($this->hasNoOptionsToParse()) {
            return '';
        }

        return $this->options()->toString(sortedlc: true);
    }

    /**
     * Whether the description is known to carry no options without parsing it.
     */
    private function hasNoOptionsToParse(): bool
    {
        return $this->options === null
            && !str_contains(
                $this->attribute,
                ';',
            );
    }

    /**
     * A one time check and load of any attribute options.
     */
    private function options(): Options
    {
        if ($this->options !== null) {
            return $this->options;
        }
        if (!str_contains($this->attribute, ';')) {
            $this->options = new Options();

            return $this->options;
        }
        $options = explode(';', $this->attribute);
        $this->attribute = (string) array_shift($options);
        $this->options = new Options(...$options);

        return $this->options;
    }

    /**
     * Drops one held value for each value listed, leaving any further occurrences in place.
     *
     * @param string[] $values
     * @return list<string>
     */
    private function withoutOneOfEach(array $values): array
    {
        $remaining = array_count_values($values);
        $kept = [];

        foreach ($this->values as $value) {
            if (($remaining[$value] ?? 0) > 0) {
                $remaining[$value]--;

                continue;
            }

            $kept[] = $value;
        }

        return $kept;
    }

    /**
     * Drops every held value matching a listed value, ignoring ASCII case as strcasecmp does.
     *
     * @param string[] $values
     * @return list<string>
     */
    private function withoutAnyCaseOf(array $values): array
    {
        $removed = [];

        foreach ($values as $value) {
            $removed[strtolower($value)] = true;
        }
        $kept = [];

        foreach ($this->values as $value) {
            if (isset($removed[strtolower($value)])) {
                continue;
            }

            $kept[] = $value;
        }

        return $kept;
    }
}
