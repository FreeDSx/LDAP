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

use function strcmp;

/**
 * A name and optional identifier assertion held as the keys of its parts, for part rules whose keys decide equality.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class KeyedNameAndOptionalUidAssertion implements PreparedAssertionInterface
{
    /**
     * @param ?string $uidKey The identifier's key, or null when the assertion has none.
     * @param string $key The whole assertion's key, the name's key alone when it has no identifier.
     */
    public function __construct(
        private DistinguishedNameComparator $name,
        private BitStringComparator $uid,
        private string $nameKey,
        private ?string $uidKey,
        private string $key,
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

        if ($this->name->indexKey($parsed->name) !== $this->nameKey) {
            return false;
        }

        if ($parsed->uid === null || $this->uidKey === null) {
            return $parsed->uid === null && $this->uidKey === null;
        }

        return $this->uid->indexKey($parsed->uid) === $this->uidKey;
    }
}
