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

namespace FreeDSx\Ldap\Schema\Matching\Assertion;

use FreeDSx\Ldap\Schema\Matching\Comparator\BitStringComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\DistinguishedNameComparator;
use FreeDSx\Ldap\Schema\Matching\NameAndOptionalUid;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;

use function str_starts_with;
use function strcmp;
use function strlen;
use function substr_compare;

/**
 * A name and optional identifier assertion held as the keys of its parts, for part rules whose keys decide equality.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class KeyedNameAndOptionalUidAssertion implements PreparedAssertionInterface
{
    /**
     * @param string $key The whole assertion's key: the name's key, then '#' and the identifier's key when it has one.
     * @param int $nameLength The length of the name's key at the start of the whole key.
     */
    public function __construct(
        private DistinguishedNameComparator $name,
        private BitStringComparator $uid,
        private string $key,
        private int $nameLength,
    ) {}

    public function compare(string $value): int
    {
        $parsed = NameAndOptionalUid::parse($value);
        $nameKey = $this->name->indexKey($parsed->name);
        $key = $parsed->uid === null
            ? $nameKey
            : $nameKey . '#' . $this->uid->indexKey($parsed->uid);

        return strcmp(
            $key,
            $this->key,
        );
    }

    /**
     * Matched by parts: a name ending in an escaped '#' can share its key with a name and an identifier.
     */
    public function matches(string $value): bool
    {
        $parsed = NameAndOptionalUid::parse($value);
        $nameKey = $this->name->indexKey($parsed->name);

        if (strlen($nameKey) !== $this->nameLength || !str_starts_with($this->key, $nameKey)) {
            return false;
        }
        $hasUid = strlen($this->key) > $this->nameLength;

        if ($parsed->uid === null || !$hasUid) {
            return $parsed->uid === null && !$hasUid;
        }

        return substr_compare(
            $this->key,
            $this->uid->indexKey($parsed->uid),
            $this->nameLength + 1,
        ) === 0;
    }
}
