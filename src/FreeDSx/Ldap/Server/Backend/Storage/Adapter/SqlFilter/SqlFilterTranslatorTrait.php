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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\InvalidAttributeException;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDirection;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * Translates LDAP filters to SQL against the `entry_attribute_values` sidecar index.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait SqlFilterTranslatorTrait
{
    use DerivedAttributeTrait;

    private SubstringIndexInterface $substringIndex;

    private AttributeContextInterface $attributeContext;

    private AttributeIndexForms $indexForms;

    private LinkedAttributes $linked;

    /**
     * Whether the dialect reads each value set whole, the only way reading it within a naming context pays off.
     */
    private bool $readsValueSetsWhole;

    /**
     * The naming context a scoped translation reads within, set only on the copy it works on.
     */
    private ?int $namingContextId = null;

    public function translate(
        FilterInterface $filter,
        ?int $namingContextId = null,
    ): ?SqlFilterResult {
        if ($namingContextId === null) {
            return $this->dispatch($filter);
        }

        return $this->scopedCopy($namingContextId)
            ->dispatch($filter)
            ?->scopedTo($namingContextId);
    }

    /**
     * A copy reading within the naming context, leaving this shared translator as it is.
     */
    private function scopedCopy(int $namingContextId): self
    {
        $scoped = clone $this;
        $scoped->namingContextId = $namingContextId;

        return $scoped;
    }

    /**
     * An item the type cannot answer is Undefined for every entry, whatever the attribute otherwise supports.
     */
    private function supportFor(FilterInterface $filter): AttributeFilterSupport
    {
        $attribute = $filter instanceof FilterAttributeInterface
            ? $filter->getAttribute()
            : null;

        // RFC 4511 4.5.1.7: a malformed description leaves only its own item Undefined.
        if ($attribute !== null && !Attribute::isValidDescription($attribute)) {
            return AttributeFilterSupport::NeverMatches;
        }

        $conforms = !$filter instanceof AttributeValueAssertionInterface
            || $this->attributeContext->assertionValueConforms(
                $filter->getAttribute(),
                $filter->getValue(),
            );

        if (!$conforms) {
            return AttributeFilterSupport::NeverMatches;
        }

        // A substring item applies the type's SUBSTR rule, so a type declaring none cannot answer it.
        if ($filter instanceof SubstringFilter && !$this->attributeContext->hasSubstringRule($filter->getAttribute())) {
            return AttributeFilterSupport::NeverMatches;
        }

        // The rows of a stored type outside the schema answer presence and equality, keyed by the value's octets.
        if ($filter instanceof FilterAttributeInterface && $this->attributeContext->matchesByOctets($filter)) {
            return AttributeFilterSupport::Exact;
        }

        return $attribute === null
            ? AttributeFilterSupport::Exact
            : $this->attributeContext->filterSupport($attribute);
    }

    private function dispatch(FilterInterface $filter): ?SqlFilterResult
    {
        $support = $this->supportFor($filter);

        // Rows under this name alone are not the whole answer, so leave the item to the evaluator.
        if ($support === AttributeFilterSupport::NeedsEvaluator) {
            return null;
        }

        // Undefined for every entry, so it selects nothing and stays inexact for the evaluator to settle.
        if ($support === AttributeFilterSupport::NeverMatches) {
            return new SqlFilterResult(
                '1 = 0',
                [],
                isExact: false,
                shape: FilterShape::nothing(),
                correlatedSql: '1 = 0',
            );
        }

        return match (true) {
            $filter instanceof AndFilter => $this->translateAnd($filter),
            $filter instanceof OrFilter => $this->translateOr($filter),
            $filter instanceof NotFilter => $this->translateNot($filter),
            $filter instanceof PresentFilter => $this->translatePresent($filter),
            // RFC 4511 4.5.1.7.6: with no approximate rule implemented, an approximate item is treated as equality.
            $filter instanceof EqualityFilter,
            $filter instanceof ApproximateFilter => $this->translateEquality($filter),
            $filter instanceof SubstringFilter => $this->translateSubstring($filter),
            $filter instanceof GreaterThanOrEqualFilter => $this->translateGte($filter),
            $filter instanceof LessThanOrEqualFilter => $this->translateLte($filter),
            default => null,
        };
    }

    /**
     * @param string $attribute Pre-validated; safe to embed in SQL.
     */
    private function buildPresenceCheck(string $attribute): string
    {
        return $this->valueSet("s.attr_name_lower = '$attribute'");
    }

    /**
     * @param string $attribute Pre-validated; safe to embed in SQL.
     */
    private function buildValueExists(
        string $attribute,
        string $innerCondition,
    ): string {
        return $this->valueSet("s.attr_name_lower = '$attribute' AND $innerCondition");
    }

    /**
     * Entries owning a sidecar row the condition matches, within the naming context where the dialect reads sets whole.
     */
    private function valueSet(string $condition): string
    {
        // An integer the store minted, inlined since a filter's params double as its leaves' and its OR merge's values.
        $namingContext = $this->namingContextId === null || !$this->readsValueSetsWhole
            ? ''
            : "s.naming_context_id = $this->namingContextId AND ";

        return <<<SQL
            entry_id IN (SELECT s.owner_entry_id FROM entry_attribute_values s
                WHERE $namingContext$condition)
            SQL;
    }

    abstract private function valueAlias(): string;

    /**
     * Wraps an expression in a dialect-specific integer cast for numeric ordering comparisons.
     */
    abstract private function castToNumeric(string $expression): string;

    /**
     * The max integer allowed for a cast for the dialect.
     */
    abstract private function numericCastBound(): string;

    /**
     * A condition on the value alias matching every value that starts with the prefix prefixParams() binds.
     */
    abstract private function prefixCondition(string $alias): string;

    /**
     * The parameters prefixCondition() binds for a non-empty prepared prefix.
     *
     * @return list<string>
     */
    abstract private function prefixParams(string $prefix): array;

    /**
     * A single leaf's sidecar sub-select WHERE body, mirroring what buildValueExists wraps, for the streaming fast path.
     */
    private function sidecarCondition(
        string $attribute,
        ?string $inner,
    ): string {
        $condition = "s.attr_name_lower = '$attribute'";

        return $inner !== null
            ? "$condition AND $inner"
            : $condition;
    }

    /**
     * Whether the store keeps this description's values as references to the entries they name.
     */
    private function linksValuesOf(string $attributeDescription): bool
    {
        return $this->linked->links(new Attribute($attributeDescription));
    }

    /**
     * The linked attribute this description reverses.
     */
    private function reversedBy(string $attributeDescription): ?string
    {
        $attribute = new Attribute($attributeDescription);

        return $this->linked->isBacklink($attribute)
            ? $this->linked->linkedBy($attribute->getName())
            : null;
    }

    /**
     * Equality on a linked attribute, resolving the asserted DN through the unique key the entry table holds it under.
     *
     * @param string $attribute Pre-validated; safe to embed in SQL.
     */
    private function translateLinkedEquality(
        string $attribute,
        string $value,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        $alias = $direction === LinkDirection::Forward
            ? 't'
            : 'o';

        if ($direction === LinkDirection::Backward || !$this->linked->carriesUid($attribute)) {
            return $this->linkedResult(
                $attribute,
                "$alias.lc_dn = ?",
                [Dn::normalized($value)],
                $direction,
            );
        }
        // RFC 4517 4.2.34: the uid must be absent from both sides or equal in both.
        $target = $this->linked->targetOf(
            $attribute,
            $value,
        );

        return $this->linkedResult(
            $attribute,
            't.lc_dn = ? AND l.target_uid = ?',
            [
                $target->lcDn,
                $target->uid,
            ],
        );
    }

    /**
     * A leaf answered from the link table. It carries no sidecar condition, which keeps it out of the sidecar-only
     * streaming paths.
     *
     * @param string $attribute Pre-validated; safe to embed in SQL.
     * @param list<string> $params
     */
    private function linkedResult(
        string $attribute,
        ?string $target,
        array $params,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        [$selected, $joined, $alias] = match ($direction) {
            LinkDirection::Forward => ['l.owner_entry_id', 'l.target_entry_id', 't'],
            LinkDirection::Backward => ['l.target_entry_id', 'l.owner_entry_id', 'o'],
        };
        $join = $target === null
            ? ''
            : "JOIN entries $alias ON $alias.entry_id = $joined";
        $match = $target === null
            ? ''
            : " AND $target";

        // Only an asserted value is cheap to count, as no index leads with the attribute for a presence check.
        $shape = $target === null
            ? FilterShape::opaque()
            : FilterShape::counted(new LeafRows(
                "SELECT 1 FROM entry_attribute_links l $join WHERE l.attr_name_lower = '$attribute'$match",
                $params,
            ));

        // Note: The correlated form names the outer table
        return new SqlFilterResult(
            <<<SQL
                entry_id IN (
                    SELECT $selected
                    FROM entry_attribute_links l
                    $join
                    WHERE l.attr_name_lower = '$attribute'$match)
                SQL,
            $params,
            shape: $shape,
            correlatedSql: <<<SQL
                EXISTS (
                    SELECT 1
                    FROM entry_attribute_links l
                    $join
                    WHERE $selected = entries.entry_id
                      AND l.attr_name_lower = '$attribute'$match)
                SQL,
        );
    }

    /**
     * Whether the item asserts on hasSubordinates, which is computed rather than stored so no sidecar row answers it.
     */
    private function isSubordinateCheck(string $attributeDescription): bool
    {
        return self::describesType(
            $attributeDescription,
            AttributeTypeOid::NAME_HAS_SUBORDINATES,
        );
    }

    /**
     * Correlated against the outer row, which every filtered query resolves against the unaliased entries table.
     */
    private function translateHasSubordinates(string $value): ?SqlFilterResult
    {
        $exists = <<<SQL
            EXISTS (
                SELECT 1
                FROM entries child
                WHERE child.lc_parent_dn = entries.lc_dn)
            SQL;

        // The syntax check upstream leaves only the two Boolean literals; anything else is left to the evaluator.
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

    private function translatePresent(PresentFilter $filter): ?SqlFilterResult
    {
        // Every entry has a subordinate state, so asserting its presence excludes nothing.
        if ($this->isSubordinateCheck($filter->getAttribute())) {
            return new SqlFilterResult(
                '1 = 1',
                [],
                shape: FilterShape::check(),
                correlatedSql: '1 = 1',
            );
        }

        $attribute = $this->validateAttribute($filter->getAttribute());

        // Values kept as links are not in the sidecar.
        if ($this->linksValuesOf($filter->getAttribute())) {
            return $this->linkedResult(
                $attribute,
                null,
                [],
            );
        }
        $reversed = $this->reversedBy($filter->getAttribute());

        // Derived from the links naming this entry. Its presence is whether any of them do.
        if ($reversed !== null) {
            return $this->linkedResult(
                $reversed,
                null,
                [],
                LinkDirection::Backward,
            );
        }

        return new SqlFilterResult(
            $this->buildPresenceCheck($attribute),
            [],
            isExact: !$this->attributeHasOption($filter->getAttribute()),
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                null,
            ),
        );
    }

    private function translateEquality(EqualityFilter|ApproximateFilter $filter): ?SqlFilterResult
    {
        if ($this->isSubordinateCheck($filter->getAttribute())) {
            return $this->translateHasSubordinates($filter->getValue());
        }
        $attribute = $this->validateAttribute($filter->getAttribute());

        if ($this->linksValuesOf($filter->getAttribute())) {
            return $this->translateLinkedEquality(
                $attribute,
                $filter->getValue(),
            );
        }

        $reversed = $this->reversedBy($filter->getAttribute());
        if ($reversed !== null) {
            return $this->translateLinkedEquality(
                $reversed,
                $filter->getValue(),
                LinkDirection::Backward,
            );
        }

        $alias = $this->valueAlias();
        $value = $filter->getValue();

        // One object identifier has several spellings, and every one of them is offered to the index.
        $spellings = $this->attributeContext->oidSpellings(
            $filter->getAttribute(),
            $value,
        );

        if ($spellings !== null) {
            return $this->valueListResult(
                $attribute,
                array_map(
                    fn(string $spelling): string => $this->prepareMatchValue($spelling),
                    $spellings,
                ),
                // Exact for stored values in the OID syntax, which is every value validation lets through.
                isExact: !$this->attributeHasOption($filter->getAttribute())
                    && $this->spellingsIndexWhole($spellings),
            );
        }

        // Stored text and the assertion can spell the same integer differently, so those compare as numbers. The
        // cast saturates at the platform integer, making it a superset the evaluator still has to check.
        if ($this->attributeContext->isIntegerOrdered($filter->getAttribute()) === true) {
            $condition = sprintf(
                '%s = %s',
                $this->castToNumeric($alias),
                $this->castToNumeric('?'),
            );

            return new SqlFilterResult(
                $this->buildValueExists($attribute, $condition),
                [$this->prepareMatchValue($value)],
                isExact: false,
                sidecarCondition: $this->sidecarCondition(
                    $attribute,
                    $condition,
                ),
            );
        }

        return $this->translateRuleEquality(
            $filter->getAttribute(),
            $attribute,
            $value,
        );
    }

    /**
     * Equality against the column the writer keyed by the attribute's own rule; untranslatable when it has no key.
     *
     * @param string $rawAttribute The description as asserted, whose options bound how faithful the match can be.
     * @param string $attribute Pre-validated; safe to embed in SQL.
     */
    private function translateRuleEquality(
        string $rawAttribute,
        string $attribute,
        string $value,
    ): ?SqlFilterResult {
        $key = $this->indexForms->key($rawAttribute, $value);

        if ($key === null) {
            return null;
        }

        // Exactness is judged before truncation, since a cut key can collide with another value's.
        return $this->valueListResult(
            $attribute,
            [SqlFilterUtility::truncate($key)],
            isExact: $this->isExactEquality($key)
                && $this->indexForms->hasCanonicalEqualityKey($rawAttribute)
                && !$this->attributeHasOption($rawAttribute),
        );
    }

    /**
     * A leaf selecting the entries that hold any of the values under the attribute.
     *
     * @param string $attribute Pre-validated; safe to embed in SQL.
     * @param list<string> $values Prepared the way the sidecar's value column holds them.
     */
    private function valueListResult(
        string $attribute,
        array $values,
        bool $isExact,
    ): SqlFilterResult {
        $seekCondition = $this->sidecarCondition(
            $attribute,
            $this->valueAlias() . ' = ?',
        );
        $condition = count($values) === 1
            ? $this->valueAlias() . ' = ?'
            : sprintf(
                '%s IN (%s)',
                $this->valueAlias(),
                SqlFilterUtility::markers(count($values)),
            );

        return new SqlFilterResult(
            $this->buildValueExists(
                $attribute,
                $condition,
            ),
            $values,
            isExact: $isExact,
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                $condition,
            ),
            valuesOf: $attribute,
            sidecarSeeks: array_map(
                static fn(string $value): SidecarLeaf => new SidecarLeaf(
                    $seekCondition,
                    [$value],
                ),
                $values,
            ),
        );
    }

    /**
     * Truncation preserves lexical GTE when query <= 255 chars: full >= query implies its prefix >= query.
     */
    private function translateGte(GreaterThanOrEqualFilter $filter): ?SqlFilterResult
    {
        return $this->translateOrdered(
            $filter->getAttribute(),
            $filter->getValue(),
            '>=',
            lexicalCanBeExact: true,
        );
    }

    /**
     * Lexical LTE under truncation admits false positives (stored value > 255 whose prefix equals query).
     */
    private function translateLte(LessThanOrEqualFilter $filter): ?SqlFilterResult
    {
        return $this->translateOrdered(
            $filter->getAttribute(),
            $filter->getValue(),
            '<=',
            lexicalCanBeExact: false,
        );
    }

    /**
     * Integer-ordered attributes narrow numerically (CAST, exact inside its range); others keep the lexical comparison,
     * whose exactness the caller bounds via $lexicalCanBeExact (GTE can be exact, LTE cannot under truncation).
     */
    private function translateOrdered(
        string $rawAttribute,
        string $value,
        string $operator,
        bool $lexicalCanBeExact,
    ): ?SqlFilterResult {
        $attribute = $this->validateAttribute($rawAttribute);
        $hasOption = $this->attributeHasOption($rawAttribute);

        if ($this->attributeContext->isIntegerOrdered($rawAttribute) === true) {
            $prepared = $this->prepareMatchValue($value);
            $condition = sprintf(
                '%s %s %s',
                $this->castToNumeric($this->valueAlias()),
                $operator,
                $this->castToNumeric('?'),
            );

            return new SqlFilterResult(
                $this->buildValueExists($attribute, $condition),
                [$prepared],
                // Past its range the cast saturates, which selects a superset the evaluator still has to narrow.
                isExact: !$hasOption && SqlFilterUtility::isIntegerInside(
                    $prepared,
                    $this->numericCastBound(),
                ),
                sidecarCondition: $this->sidecarCondition($attribute, $condition),
            );
        }

        $key = $this->indexForms->orderingKey($rawAttribute, $value);

        if ($key === null) {
            return null;
        }

        $condition = $this->valueAlias() . " $operator ?";

        return new SqlFilterResult(
            $this->buildValueExists($attribute, $condition),
            [SqlFilterUtility::truncate($key)],
            isExact: $lexicalCanBeExact
                && SqlFilterUtility::isExactOrderingKey($key)
                && $this->matchesCaseFolded($attribute)
                && !$hasOption,
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                $condition,
            ),
        );
    }

    private function translateSubstring(SubstringFilter $filter): ?SqlFilterResult
    {
        $attribute = $this->validateAttribute($filter->getAttribute());

        $startsWith = $filter->getStartsWith();
        $contains = $filter->getContains();
        $endsWith = $filter->getEndsWith();

        if ($startsWith === null && $contains === [] && $endsWith === null) {
            return null;
        }

        $indexed = $this->indexedSubstring(
            $filter->getAttribute(),
            $attribute,
            $startsWith,
            $contains,
            $endsWith,
        );
        if ($indexed !== null) {
            return $indexed;
        }

        // A prefix-anchored match is the only valid superset under truncation; other fragments fall back to presence + PHP re-eval.
        $fragment = $startsWith === null
            ? null
            : $this->indexForms->fragment(
                $filter->getAttribute(),
                $startsWith,
            );
        $prefix = $fragment === null
            ? ''
            : SqlFilterUtility::truncate($fragment);

        if ($prefix !== '') {
            $inner = $this->prefixCondition($this->valueAlias());
            $sql = $this->buildValueExists(
                $attribute,
                $inner,
            );
            $params = $this->prefixParams($prefix);
            $sidecar = $this->sidecarCondition(
                $attribute,
                $inner,
            );
        } else {
            $sql = $this->buildPresenceCheck($attribute);
            $params = [];
            $sidecar = $this->sidecarCondition(
                $attribute,
                null,
            );
        }

        $fragmentsAreExact = $prefix !== ''
            && $this->isExactSubstring(
                $startsWith,
                $contains,
                $endsWith,
            );

        $isExact = $fragmentsAreExact
            && $this->matchesCaseFolded($attribute)
            && !$this->attributeHasOption($filter->getAttribute());

        return new SqlFilterResult(
            $sql,
            $params,
            isExact: $isExact,
            sidecarCondition: $sidecar,
        );
    }

    /**
     * The substring index's candidate-narrowing predicate for an infix/suffix filter, or null when it does not apply.
     *
     * @param string $rawAttribute The description as asserted, which resolves the SUBSTR rule the index must suit.
     * @param string $attribute Pre-validated; safe to embed in SQL.
     * @param array<string> $contains
     */
    private function indexedSubstring(
        string $rawAttribute,
        string $attribute,
        ?string $startsWith,
        array $contains,
        ?string $endsWith,
    ): ?SqlFilterResult {
        if ($startsWith !== null) {
            return null;
        }
        $fragments = $this->substringFragments(
            $rawAttribute,
            $contains,
            $endsWith,
        );

        return $fragments === null
            ? null
            : $this->substringIndex->buildSubstringPredicate(
                $attribute,
                $fragments,
                $this->namingContextId,
            );
    }

    /**
     * The fragments as the SUBSTR rule prepares them, which is how the index holds values, or null when it cannot.
     *
     * @param string $rawAttribute The description as asserted, which resolves the SUBSTR rule.
     * @param array<string> $contains
     *
     * @return list<string>|null
     */
    private function substringFragments(
        string $rawAttribute,
        array $contains,
        ?string $endsWith,
    ): ?array {
        $asserted = array_values($contains);

        if ($endsWith !== null) {
            $asserted[] = $endsWith;
        }
        $fragments = [];

        foreach ($asserted as $fragment) {
            $prepared = $this->indexForms->substringFragment(
                $rawAttribute,
                $fragment,
            );

            if ($prepared === null) {
                return null;
            }
            $fragments[] = $prepared;
        }

        return $fragments;
    }

    /**
     * Whether every spelling is indexed whole, so matching one of them is matching the identifier.
     *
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
        // A cut key matches an assertion of the limit's length, or one shorter once MySQL pads a trailing space.
        return Text::isAscii($value)
            && Text::isUtf8($value)
            && Text::lengthOf($value) < SqlFilterUtility::MAX_INDEXED_VALUE_CHARS - 1;
    }

    /**
     * Values are indexed and compared case-folded, so a case-sensitive attribute needs the caller to re-check.
     *
     * Unresolved attributes fall back to true, keeping the schema-less behaviour the in-process evaluator also has.
     */
    private function matchesCaseFolded(string $attribute): bool
    {
        return $this->attributeContext->isCaseInsensitive($attribute) ?? true;
    }

    /**
     * @param array<string> $contains
     */
    private function isExactSubstring(
        ?string $startsWith,
        array $contains,
        ?string $endsWith,
    ): bool {
        if ($startsWith === null) {
            return false;
        }

        if ($contains !== [] || $endsWith !== null) {
            return false;
        }

        return Text::isAscii($startsWith)
            && Text::isUtf8($startsWith)
            && Text::lengthOf($startsWith) <= SqlFilterUtility::MAX_INDEXED_VALUE_CHARS;
    }

    /**
     * Prepared the same way the sidecar's value_lower was written, so SQL and the evaluator agree.
     */
    private function prepareMatchValue(string $value): string
    {
        return SqlFilterUtility::normalize($value);
    }

    private function translateAnd(AndFilter $filter): ?SqlFilterResult
    {
        $kept = [];
        $nothing = null;
        $isComplete = true;

        foreach ($filter->get() as $child) {
            $result = $this->dispatch($child);
            if ($result === null) {
                $isComplete = false;
                continue;
            }

            // A false part makes the AND false; an undefined one leaves it never true, for the evaluator to settle.
            if ($result->shape->kind === FilterShapeKind::Nothing && $nothing?->isExact !== true) {
                $nothing = $result;
            }
            $kept[] = $result;
        }

        if ($nothing !== null) {
            return $nothing;
        }

        if ($kept === []) {
            return null;
        }

        return $this->composite(
            $kept,
            'AND',
            $isComplete,
        );
    }

    /**
     * Equalities on one attribute merge into a single value list, one condition however many values it holds.
     */
    private function translateOr(OrFilter $filter): ?SqlFilterResult
    {
        // RFC 4526 absolute false, which is False rather than Undefined.
        if (Filters::isAbsoluteFalse($filter)) {
            return new SqlFilterResult(
                '1 = 0',
                [],
                isExact: true,
                shape: FilterShape::nothing(),
                correlatedSql: '1 = 0',
            );
        }
        $children = [];
        $values = [];
        $isExact = [];
        $nothing = null;

        foreach ($filter->get() as $child) {
            $result = $this->dispatch($child);
            if ($result === null) {
                return null;
            }

            // A part matching no entry adds nothing to the OR, though an undefined one still leaves it inexact.
            if ($result->shape->kind === FilterShapeKind::Nothing) {
                $nothing = $nothing?->isExact === false
                    ? $nothing
                    : $result;

                continue;
            }
            $attribute = $result->valuesOf;
            if ($attribute === null) {
                $children[] = $result;

                continue;
            }
            $values[$attribute] ??= [];
            array_push(
                $values[$attribute],
                ...$result->params,
            );
            $isExact[$attribute] = ($isExact[$attribute] ?? true) && $result->isExact;
        }

        foreach ($values as $attribute => $list) {
            $children[] = $this->valueListResult(
                $attribute,
                $list,
                $isExact[$attribute] ?? false,
            );
        }

        $or = match (count($children)) {
            0 => $nothing,
            1 => $children[0],
            default => $this->composite(
                $children,
                'OR',
            ),
        };

        return $nothing?->isExact === false
            ? $or?->inexact()
            : $or;
    }

    /**
     * Children joined by the operator, exact only when every child is and none was left to the evaluator.
     *
     * @param list<SqlFilterResult> $children
     */
    private function composite(
        array $children,
        string $operator,
        bool $isComplete = true,
    ): SqlFilterResult {
        $parts = [];
        $correlatedParts = [];
        $shapes = [];
        $params = [];
        $isExact = $isComplete;
        $allCorrelatable = true;

        foreach ($children as $child) {
            $parts[] = '(' . $child->sql . ')';
            $shapes[] = $child->shape;
            array_push(
                $params,
                ...$child->params,
            );
            $isExact = $isExact && $child->isExact;

            if ($child->correlatedSql === null) {
                $allCorrelatable = false;
            } else {
                $correlatedParts[] = '(' . $child->correlatedSql . ')';
            }
        }

        return new SqlFilterResult(
            SqlFilterUtility::grouped(
                $parts,
                $operator,
            ),
            $params,
            isExact: $isExact,
            shape: $operator === 'AND'
                ? FilterShape::all($shapes)
                : FilterShape::any($shapes),
            correlatedSql: $allCorrelatable
                ? SqlFilterUtility::grouped(
                    $correlatedParts,
                    $operator,
                )
                : null,
        );
    }

    private function translateNot(NotFilter $filter): ?SqlFilterResult
    {
        $result = $this->dispatch($filter->get());

        // A non-exact item stands for a superset, whose complement is a subset the evaluator cannot widen back.
        if ($result === null || !$result->isExact) {
            return null;
        }

        // An assertion the schema defines is false when the entry lacks the attribute, so negating it legitimately
        // matches those rows and plain `NOT (...)` is precise.
        return new SqlFilterResult(
            'NOT (' . $result->sql . ')',
            $result->params,
            shape: FilterShape::not($result->shape),
            correlatedSql: $result->correlatedSql !== null
                ? 'NOT (' . $result->correlatedSql . ')'
                : null,
        );
    }

    /**
     * The lowercased attribute type an identifier may carry, once the RFC 4512 2.5 grammar admits it.
     *
     * @throws InvalidAttributeException
     */
    private function validateAttribute(string $attribute): string
    {
        if (!Attribute::isValidDescription($attribute)) {
            throw new InvalidAttributeException(sprintf(
                'Attribute description "%s" is not a valid RFC 4512 attribute description.',
                $attribute,
            ));
        }

        return explode(
            ';',
            strtolower($attribute),
            2,
        )[0];
    }

    /**
     * An option-bearing filter is a SQL superset, since the base-keyed sidecar cannot distinguish the subtype.
     */
    private function attributeHasOption(string $attribute): bool
    {
        return str_contains($attribute, ';');
    }
}
