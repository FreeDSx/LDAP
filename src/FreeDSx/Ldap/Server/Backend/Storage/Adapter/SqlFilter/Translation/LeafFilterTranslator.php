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
use function array_push;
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
        private AttributeTargetResolver $targets,
    ) {}

    public function translatePresent(
        PresentFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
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
        $targets = $this->targets->resolve($rawAttribute);
        $arms = [];

        if ($targets->sidecar !== []) {
            $arms[] = $this->sidecar->inContext($namingContextId)->presence(
                $targets->sidecar,
                !$targets->attribute->hasOption,
            );
        }
        array_push(
            $arms,
            ...$this->linked->translatePresent($targets),
        );

        return SqlFilterComposite::orAll($arms);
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
        $targets = $this->targets->resolve($rawAttribute);
        $sharesKey = $targets->isSingle() || $this->indexForms->sharesEqualityKey(
            $targets->attribute->raw,
            $targets->expanded,
        );

        if (!$sharesKey) {
            return null;
        }
        $linkedArms = $this->linked->translateEquality(
            $targets,
            $value,
        );

        if ($linkedArms === null) {
            return null;
        }
        $sidecar = $targets->sidecar !== []
            ? $this->translateSidecarEquality(
                $targets->attribute,
                $targets->sidecar,
                $value,
                $namingContextId,
            )
            : null;

        if ($targets->sidecar !== [] && $sidecar === null) {
            return null;
        }
        $arms = $sidecar === null
            ? $linkedArms
            : [
                $sidecar,
                ...$linkedArms,
            ];

        return SqlFilterComposite::orAll($arms);
    }

    public function translateOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $targets = $this->targets->resolve($filter->getAttribute());

        if (!$targets->isSidecarOnly()) {
            return null;
        }
        $sharesKey = $targets->isSingle() || $this->indexForms->sharesEqualityKey(
            $targets->attribute->raw,
            $targets->expanded,
        );

        if (!$sharesKey) {
            return null;
        }
        $integerOrdered = $this->attributeContext->isIntegerOrdered($targets->attribute->raw) === true;

        if ($integerOrdered && !$this->allIntegerBacked($targets->sidecar)) {
            return null;
        }

        if ($integerOrdered) {
            return $this->translateIntegerOrdered(
                $filter,
                $targets->attribute,
                $targets->sidecar,
                $namingContextId,
            );
        }

        return $this->translateLexicalOrdered(
            $filter,
            $targets->attribute,
            $targets->sidecar,
            $namingContextId,
        );
    }

    /**
     * @param non-empty-list<string> $sidecar
     */
    private function translateSidecarEquality(
        ValidatedAttribute $attribute,
        array $sidecar,
        string $value,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        // One object identifier has several spellings that must all be offered to the index.
        $spellings = $this->attributeContext->oidSpellings(
            $attribute->raw,
            $value,
        );

        if ($spellings !== null) {
            return $this->translateOidEquality(
                $attribute,
                $sidecar,
                $spellings,
                $namingContextId,
            );
        }
        $integerOrdered = $this->attributeContext->isIntegerOrdered($attribute->raw) === true;

        if ($integerOrdered && !$this->allIntegerBacked($sidecar)) {
            return null;
        }

        if ($integerOrdered) {
            return $this->translateIntegerEquality(
                $sidecar,
                $value,
                $namingContextId,
            );
        }

        return $this->translateRuleEquality(
            $attribute,
            $sidecar,
            $value,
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
        // An EXISTS can make MySQL and MariaDB read every parent in the directory again for each batch.
        $child = <<<SQL
            (
                SELECT 1
                FROM entries child
                WHERE {$this->dialect->dnKey('child.lc_parent_dn')} = {$this->dialect->dnKey('entries.lc_dn')}
                LIMIT 1)
            SQL;

        $sql = match (strtoupper($value)) {
            'TRUE' => "$child IS NOT NULL",
            'FALSE' => "$child IS NULL",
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
     * @param non-empty-list<string> $sidecar
     * @param list<string> $spellings
     */
    private function translateOidEquality(
        ValidatedAttribute $attribute,
        array $sidecar,
        array $spellings,
        ?int $namingContextId,
    ): SqlFilterResult {
        $values = array_map(
            static fn(string $spelling): string => SqlFilterUtility::normalize($spelling),
            $spellings,
        );
        $isExact = !$attribute->hasOption && $this->spellingsIndexWhole($spellings);

        return $this->sidecar->inContext($namingContextId)->valueList(
            $sidecar,
            $values,
            $isExact,
        );
    }

    /**
     * @param non-empty-list<string> $sidecar
     */
    private function translateIntegerEquality(
        array $sidecar,
        string $value,
        ?int $namingContextId,
    ): SqlFilterResult {
        // Numeric casts saturate at the dialect limit and stay inexact for the evaluator to verify.
        return $this->sidecar->inContext($namingContextId)->value(
            $sidecar,
            $this->numericCondition('='),
            [SqlFilterUtility::normalize($value)],
            false,
        );
    }

    /**
     * @param non-empty-list<string> $sidecar
     */
    private function translateRuleEquality(
        ValidatedAttribute $attribute,
        array $sidecar,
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
            $sidecar,
            [SqlFilterUtility::truncate($key)],
            $isExact,
        );
    }

    /**
     * @param non-empty-list<string> $sidecar
     */
    private function translateIntegerOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ValidatedAttribute $attribute,
        array $sidecar,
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
            $sidecar,
            $this->numericCondition($operator),
            [$prepared],
            $isExact,
        );
    }

    /**
     * @param non-empty-list<string> $sidecar
     */
    private function translateLexicalOrdered(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        ValidatedAttribute $attribute,
        array $sidecar,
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
            $sidecar,
            SidecarFilterSql::VALUE_ALIAS . " $operator ?",
            [SqlFilterUtility::truncate($key)],
            $isExact,
        );
    }

    /**
     * @param non-empty-list<string> $attributes
     */
    private function allIntegerBacked(array $attributes): bool
    {
        foreach ($attributes as $attribute) {
            if (!$this->isIntegerBacked($attribute)) {
                return false;
            }
        }

        return true;
    }

    private function isIntegerBacked(string $attribute): bool
    {
        return $this->attributeContext->isIntegerOrdered($attribute) === true
            && $this->attributeContext->hasIntegerSyntax($attribute);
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
