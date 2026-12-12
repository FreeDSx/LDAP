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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * Converts between an entry and the row that stores it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EntryRowCodec
{
    /**
     * Normalized names held at most, since entries can carry any number of distinct attribute options.
     */
    private const BASE_NAME_LIMIT = 1024;

    /**
     * @var array<string, string> Each stored attribute name seen, mapped to its normalized base name.
     */
    private array $baseNames = [];

    public function __construct(private readonly LinkedAttributes $linked) {}

    /**
     * The attribute blob stored in an entry's row; a linked attribute is kept in its own table instead.
     */
    public function encode(Entry $entry): string
    {
        $attributes = [];

        foreach ($entry->getAttributes() as $attribute) {
            if ($this->linked->heldApart($attribute)) {
                continue;
            }

            $attributes[$attribute->getDescription()] = array_values($attribute->getValues());
        }

        return serialize($attributes);
    }

    /**
     * @param array<array-key, mixed> $row
     * @param array<string, true>|null $allowed Base names to materialize, or null for all.
     * @param array<string, list<string>> $links Already fetched link values, keyed by the name each is returned under.
     *
     * @throws StorageIoException when the row's attribute blob cannot be decoded
     */
    public function decode(
        array $row,
        ?array $allowed = null,
        array $links = [],
    ): Entry {
        $dn = $this->dnOf($row);
        $childFlag = $this->childFlag($row);

        // A projection that materializes nothing, such as a 1.1 request, never reads the blob.
        if ($allowed === []) {
            return Entry::raw(
                $dn,
                $childFlag,
            );
        }

        return Entry::raw(
            $dn,
            [
                ...$this->storedAttributes(
                    $row,
                    $allowed,
                ),
                ...$this->linkedAttributes(
                    $links,
                    $allowed,
                ),
                ...$childFlag,
            ],
        );
    }

    /**
     * The row's DN, carrying its stored canonical form when the query selected it.
     *
     * @param array<array-key, mixed> $row
     */
    private function dnOf(array $row): Dn
    {
        $dn = isset($row['dn']) && is_string($row['dn'])
            ? $row['dn']
            : '';

        return isset($row['lc_dn']) && is_string($row['lc_dn'])
            ? Dn::fromStored($dn, $row['lc_dn'])
            : new Dn($dn);
    }

    /**
     * Present only when the query projected it. This spares the resolver a query per entry.
     *
     * @param array<array-key, mixed> $row
     *
     * @return list<Attribute>
     */
    private function childFlag(array $row): array
    {
        if (!isset($row['has_children'])) {
            return [];
        }

        return [new Attribute(
            AttributeTypeOid::NAME_HAS_SUBORDINATES,
            $row['has_children'] ? 'TRUE' : 'FALSE',
        )];
    }

    /**
     * @param array<array-key, mixed> $row
     * @param array<string, true>|null $allowed
     *
     * @return list<Attribute>
     *
     * @throws StorageIoException
     */
    private function storedAttributes(
        array $row,
        ?array $allowed,
    ): array {
        $blob = isset($row['attributes']) && is_string($row['attributes'])
            ? $row['attributes']
            : 'a:0:{}';

        /** @var array<string, list<string>>|false $raw Trusted: written by {@see encode()} from {@see Attribute::getValues()}: string[]. */
        $raw = @unserialize(
            $blob,
            ['allowed_classes' => false],
        );

        if (!is_array($raw)) {
            throw new StorageIoException('Failed to decode entry attributes; storage row is corrupted.');
        }
        $attributes = [];

        foreach ($raw as $name => $values) {
            if ($allowed !== null && !isset($allowed[$this->baseNames[$name] ?? $this->rememberBaseName($name)])) {
                continue;
            }

            // An unserialized list is a hash at 40 bytes a slot; packed, it takes 16.
            $attributes[] = Attribute::fromArray(
                $name,
                array_values($values),
            );
        }

        return $attributes;
    }

    /**
     * @param array<string, list<string>> $links
     * @param array<string, true>|null $allowed
     *
     * @return list<Attribute>
     */
    private function linkedAttributes(
        array $links,
        ?array $allowed,
    ): array {
        $attributes = [];

        foreach ($links as $name => $values) {
            if ($allowed !== null && !isset($allowed[$this->baseNames[$name] ?? $this->rememberBaseName($name)])) {
                continue;
            }

            $attributes[] = Attribute::fromArray(
                $name,
                $values,
            );
        }

        return $attributes;
    }

    /**
     * Normalizes a stored attribute name once, since every row of a search repeats the same few names.
     */
    private function rememberBaseName(string $name): string
    {
        if (count($this->baseNames) >= self::BASE_NAME_LIMIT) {
            $this->baseNames = [];
        }

        return $this->baseNames[$name] = Attribute::normalizeName($name);
    }
}
