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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function str_contains;
use function strtolower;

/**
 * How a sort key orders rows in SQL, and where a typedown assertion falls in that order.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SqlSortKeys
{
    /**
     * The widest integer every dialect's cast holds exactly.
     */
    private const INTEGER_BOUND = '9223372036854775807';

    public function __construct(
        private AttributeContextInterface $attributeContext,
        private AttributeIndexForms $indexForms,
        private LinkedAttributes $linked,
    ) {}

    /**
     * A linked attribute or a back-link orders by the DNs its links name, kept apart from the value index.
     */
    public function specOf(SortKey $sortKey): SortKeySpec
    {
        $name = $sortKey->getAttribute();
        $direction = $sortKey->getUseReverseOrder()
            ? 'DESC'
            : 'ASC';
        $attribute = new Attribute($name);
        $reversed = $this->linked->linkedBy($name);

        if ($this->linked->links($attribute)) {
            return new SortKeySpec(
                strtolower($this->linked->primaryName($name)),
                $direction,
                source: $this->linked->carriesUid($name)
                    ? SortKeySource::LinksWithUid
                    : SortKeySource::Links,
            );
        }
        if ($reversed !== null && $this->linked->isBacklink($attribute)) {
            return new SortKeySpec(
                strtolower($reversed),
                $direction,
                source: SortKeySource::Backlinks,
            );
        }

        return new SortKeySpec(
            strtolower($name),
            $direction,
            $this->attributeContext->sortsNumerically(
                $name,
                $sortKey->getOrderingRule(),
            ),
        );
    }

    /**
     * The assertion as the sort stores its key, or null when SQL could order it other than the key's rule would.
     */
    public function boundaryOf(
        SortKey $sortKey,
        string $assertion,
    ): ?SortBoundary {
        $spec = $this->specOf($sortKey);
        if ($spec->source !== SortKeySource::Values || str_contains($sortKey->getAttribute(), ';')) {
            return null;
        }
        $value = $spec->numeric
            ? $this->integerBoundary($assertion)
            : $this->lexicalBoundary(
                $sortKey,
                $assertion,
            );

        return $value === null
            ? null
            : new SortBoundary(
                $spec,
                $value,
            );
    }

    /**
     * Only an integer the cast holds exactly compares as the integer rule compares it.
     */
    private function integerBoundary(string $assertion): ?string
    {
        return SqlFilterUtility::isIntegerInside(
            $assertion,
            self::INTEGER_BOUND,
        )
            ? $assertion
            : null;
    }

    /**
     * Descending stays exact below 254 characters, since a cut stored key may end in a space padding ignores.
     */
    private function lexicalBoundary(
        SortKey $sortKey,
        string $assertion,
    ): ?string {
        $attribute = $sortKey->getAttribute();
        $key = $this->indexForms->orderingKey(
            $attribute,
            $assertion,
            $sortKey->getOrderingRule(),
        );
        if ($key === null || !SqlFilterUtility::isExactOrderingKey($key)) {
            return null;
        }
        $isCaseFolded = $this->attributeContext->isCaseInsensitive($attribute) ?? true;
        $isWithinColumn = !$sortKey->getUseReverseOrder()
            || Text::lengthOf($key) < SqlFilterUtility::MAX_INDEXED_VALUE_CHARS - 1;

        return $isCaseFolded && $isWithinColumn
            ? $key
            : null;
    }
}
