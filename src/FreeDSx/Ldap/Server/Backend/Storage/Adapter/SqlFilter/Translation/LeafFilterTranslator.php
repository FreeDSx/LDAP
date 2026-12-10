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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\SqlFilterDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;

use function array_map;
use function sprintf;
use function strtoupper;

/**
 * Translates non-substring LDAP leaf filters (presence, equality, ordering, and hasSubordinates).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LeafFilterTranslator
{
    use DerivedAttributeTrait;

    public function __construct(
        private SqlFilterDialectInterface $dialect,
        private SidecarFilterSql $sidecar,
        private LinkedFilterTranslator $linked,
        private AttributeContextInterface $attributeContext,
        private AttributeIndexForms $indexForms,
    ) {}

    public function translatePresent(
        PresentFilter $filter,
        ?int $namingContextId,
    ): SqlFilterResult {
        $rawAttribute = $filter->getAttribute();

        // Every entry has a subordinate state, making presence unconditionally true.
        if ($this->isSubordinateCheck($rawAttribute)) {
            return new SqlFilterResult(
                '1 = 1',
                [],
                shape: FilterShape::check(),
                correlatedSql: '1 = 1',
            );
        }
        $attribute = ValidatedAttribute::from($rawAttribute);
        $linked = $this->linked->translatePresent($attribute);

        if ($linked !== null) {
            return $linked;
        }

        return $this->sidecar->inContext($namingContextId)->presence(
            $attribute->name,
            !$attribute->hasOption,
        );
    }

    public function translateEquality(
        EqualityFilter|ApproximateFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $rawAttribute = $filter->getAttribute();
        $value = $filter->getValue();

        if ($this->isSubordinateCheck($rawAttribute)) {
            return $this->translateHasSubordinates($value);
        }
        $attribute = ValidatedAttribute::from($rawAttribute);
        $linked = $this->linked->translateEquality(
            $attribute,
            $value,
        );

        if ($linked !== null) {
            return $linked;
        }

        // One object identifier has several spellings that must all be offered to the index.
        $spellings = $this->attributeContext->oidSpellings(
            $attribute->raw,
            $value,
        );

        if ($spellings !== null) {
            return $this->translateOidEquality(
                $attribute,
                $spellings,
                $namingContextId,
            );
        }

        if ($this->attributeContext->isIntegerOrdered($attribute->raw) === true) {
            return $this->translateIntegerEquality(
                $attribute->name,
                $value,
                $namingContextId,
            );
        }

        return $this->translateRuleEquality(
            $attribute,
            $value,
            $namingContextId,
        );
    }

    public function translateOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $attribute = ValidatedAttribute::from($filter->getAttribute());

        if ($this->attributeContext->isIntegerOrdered($attribute->raw) === true) {
            return $this->translateIntegerOrdered(
                $filter,
                $attribute,
                $namingContextId,
            );
        }

        return $this->translateLexicalOrdered(
            $filter,
            $attribute,
            $namingContextId,
        );
    }

    private function isSubordinateCheck(string $attributeDescription): bool
    {
        return self::describesType(
            $attributeDescription,
            AttributeTypeOid::NAME_HAS_SUBORDINATES,
        );
    }

    private function translateHasSubordinates(string $value): ?SqlFilterResult
    {
        $exists = <<<SQL
            EXISTS (
                SELECT 1
                FROM entries child
                WHERE child.lc_parent_dn = entries.lc_dn)
            SQL;

        $sql = match (strtoupper($value)) {
            'TRUE' => $exists,
            'FALSE' => "NOT $exists",
            default => null,
        };

        if ($sql === null) {
            return null;
        }

        return new SqlFilterResult(
            $sql,
            [],
            shape: FilterShape::check(),
            correlatedSql: $sql,
        );
    }

    /**
     * @param list<string> $spellings
     */
    private function translateOidEquality(
        ValidatedAttribute $attribute,
        array $spellings,
        ?int $namingContextId,
    ): SqlFilterResult {
        $values = array_map(
            static fn(string $spelling): string => SqlFilterUtility::normalize($spelling),
            $spellings,
        );
        $isExact = !$attribute->hasOption && $this->spellingsIndexWhole($spellings);

        return $this->sidecar->inContext($namingContextId)->valueList(
            $attribute->name,
            $values,
            $isExact,
        );
    }

    private function translateIntegerEquality(
        string $attribute,
        string $value,
        ?int $namingContextId,
    ): SqlFilterResult {
        // Numeric casts saturate at the dialect limit and stay inexact for the evaluator to verify.
        return $this->sidecar->inContext($namingContextId)->value(
            $attribute,
            $this->numericCondition('='),
            [SqlFilterUtility::normalize($value)],
            false,
        );
    }

    private function translateRuleEquality(
        ValidatedAttribute $attribute,
        string $value,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $key = $this->indexForms->key(
            $attribute->raw,
            $value,
        );

        if ($key === null) {
            return null;
        }

        // Exactness is judged before truncation because a cut key can collide with another value.
        $isExact = $this->isExactEquality($key)
            && $this->indexForms->hasCanonicalEqualityKey($attribute->raw)
            && !$attribute->hasOption;

        return $this->sidecar->inContext($namingContextId)->valueList(
            $attribute->name,
            [SqlFilterUtility::truncate($key)],
            $isExact,
        );
    }

    private function translateIntegerOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ValidatedAttribute $attribute,
        ?int $namingContextId,
    ): SqlFilterResult {
        $operator = $filter instanceof GreaterThanOrEqualFilter
            ? '>='
            : '<=';
        $prepared = SqlFilterUtility::normalize($filter->getValue());
        $isExact = !$attribute->hasOption && SqlFilterUtility::isIntegerInside(
            $prepared,
            $this->dialect->numericCastBound(),
        );

        return $this->sidecar->inContext($namingContextId)->value(
            $attribute->name,
            $this->numericCondition($operator),
            [$prepared],
            $isExact,
        );
    }

    private function translateLexicalOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ValidatedAttribute $attribute,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $key = $this->indexForms->orderingKey(
            $attribute->raw,
            $filter->getValue(),
        );

        if ($key === null) {
            return null;
        }
        $isGte = $filter instanceof GreaterThanOrEqualFilter;
        $operator = $isGte
            ? '>='
            : '<=';

        // Under truncation, GTE stays exact for queries <= 255 chars while LTE admits false positives.
        $isExact = $isGte
            && SqlFilterUtility::isExactOrderingKey($key)
            && ($this->attributeContext->isCaseInsensitive($attribute->name) ?? true)
            && !$attribute->hasOption;

        return $this->sidecar->inContext($namingContextId)->value(
            $attribute->name,
            SidecarFilterSql::VALUE_ALIAS . " $operator ?",
            [SqlFilterUtility::truncate($key)],
            $isExact,
        );
    }

    private function numericCondition(string $operator): string
    {
        return sprintf(
            '%s %s %s',
            $this->dialect->castToNumeric(SidecarFilterSql::VALUE_ALIAS),
            $operator,
            $this->dialect->castToNumeric('?'),
        );
    }

    /**
     * @param list<string> $spellings
     */
    private function spellingsIndexWhole(array $spellings): bool
    {
        foreach ($spellings as $spelling) {
            if (!$this->isExactEquality($spelling)) {
                return false;
            }
        }

        return true;
    }

    private function isExactEquality(string $value): bool
    {
        // A cut key matches values at the limit length or shorter once MySQL pads trailing spaces.
        return Text::isAscii($value)
            && Text::isUtf8($value)
            && Text::lengthOf($value) < SqlFilterUtility::MAX_INDEXED_VALUE_CHARS - 1;
    }
}
