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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search;

use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkWindow;

use function array_fill_keys;

/**
 * What a read materializes: which attributes, how many values of a linked attribute, and whether it has children.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryProjection
{
    /**
     * Linked values read per attribute when the caller names no bound of its own.
     */
    public const DEFAULT_LINK_CAP = 1500;

    /**
     * @param list<string>|null $attributes Lowercase base attribute names to materialize, or null for all.
     * @param ?int $linkCap Values read per linked attribute: null for every value, zero for none of them.
     * @param bool $withHasSubordinates Whether a read able to answer hasSubordinates alongside the row should.
     * @param array<string, LinkWindow> $windows The slice asked for, by normalized linked attribute description.
     * @param list<string> $backlinks Lowercased back-link names to read, which nothing but an explicit ask fills.
     */
    public function __construct(
        public ?array $attributes = null,
        public ?int $linkCap = self::DEFAULT_LINK_CAP,
        public bool $withHasSubordinates = false,
        public array $windows = [],
        public array $backlinks = [],
    ) {}

    /**
     * The link cap a configured maximum stands for: the default when unset, and every value at zero.
     */
    public static function linkCapFor(?int $maxLinkedValues): ?int
    {
        return match ($maxLinkedValues) {
            null => self::DEFAULT_LINK_CAP,
            0 => null,
            default => $maxLinkedValues,
        };
    }

    /**
     * Every value of every linked attribute, for callers that write back what they read or hand it to a replica.
     *
     * @param list<string>|null $attributes
     */
    public static function unbounded(?array $attributes = null): self
    {
        return new self(
            $attributes,
            null,
        );
    }

    /**
     * Nothing an entry holds but its entryUUID.
     */
    public static function uuidOnly(): self
    {
        return new self(
            [strtolower(AttributeTypeOid::NAME_ENTRY_UUID)],
            linkCap: 0,
        );
    }

    /**
     * What a removal loads of its target: every linked value when a control reads the entry, otherwise none.
     */
    public static function forRemoval(bool $entryRead): self
    {
        return $entryRead
            ? self::unbounded()
            : new self(linkCap: 0);
    }

    /**
     * The same projection also materializing the given base attribute.
     */
    public function including(string $attribute): self
    {
        if ($this->attributes === null) {
            return $this;
        }

        return new self(
            array_values(array_unique([
                ...$this->attributes,
                strtolower($attribute),
            ])),
            $this->linkCap,
            $this->withHasSubordinates,
            $this->windows,
            $this->backlinks,
        );
    }

    /**
     * The base names to materialize as a set, or null for every attribute.
     *
     * @return array<string, true>|null
     */
    public function allowed(): ?array
    {
        return $this->attributes === null
            ? null
            : array_fill_keys(
                $this->attributes,
                true,
            );
    }
}
