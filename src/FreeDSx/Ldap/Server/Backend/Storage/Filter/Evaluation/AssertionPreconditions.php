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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Schema\Validation\Syntax\OidSyntaxValidator;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\UndefinedCause;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;
use Closure;

/**
 * Whether a filter item can be answered at all, decided by the description and value it names and kept for the process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AssertionPreconditions
{
    use DerivedAttributeTrait;

    private const MAX_REMEMBERED_DESCRIPTIONS = 1024;

    /**
     * Assertion answers are kept for this many attribute descriptions or rules, each holding the values below.
     */
    private const MAX_REMEMBERED_NAMES = 64;

    private const MAX_REMEMBERED_VALUES = 64;

    /**
     * Whether the schema defines each attribute description a filter names.
     *
     * @var BoundedMemo<string, bool>
     */
    private BoundedMemo $recognizedDescriptions;

    /**
     * Whether each assertion value conforms to its attribute's syntax, by description then value.
     *
     * @var BoundedMemo<string, BoundedMemo<string, bool>>
     */
    private BoundedMemo $conformingValues;

    /**
     * Whether each equality assertion value is valid for its attribute, by description then value.
     *
     * @var BoundedMemo<string, BoundedMemo<string, bool>>
     */
    private BoundedMemo $validAssertions;

    /**
     * Whether each extensible match value conforms to its rule's syntax, by rule then value.
     *
     * @var BoundedMemo<string, BoundedMemo<string, bool>>
     */
    private BoundedMemo $ruleConformingValues;

    public function __construct(
        private Schema $schema,
        private AttributeSyntaxResolver $syntaxResolver,
        private UndefinedAttributeTypes $undefinedTypes,
    ) {
        $this->recognizedDescriptions = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            $this->schemaDefines(...),
        );
        $this->conformingValues = self::answersByValue($this->syntaxResolver->conforms(...));
        $this->validAssertions = self::answersByValue($this->assertionValueIsValid(...));
        $this->ruleConformingValues = self::answersByValue($this->ruleValueConforms(...));
    }

    /**
     * Why the assertion is Undefined for every entry, or null when an entry decides it.
     */
    public function undefinedCause(FilterInterface $filter): ?UndefinedCause
    {
        if ($filter instanceof FilterAttributeInterface && !$this->attributeIsRecognized($filter)) {
            return UndefinedCause::UnrecognizedAttributeType;
        }
        if (!$filter instanceof AttributeValueAssertionInterface) {
            return null;
        }

        return $this->assertionIsValid($filter)
            ? null
            : UndefinedCause::InvalidAssertionValue;
    }

    /**
     * An attribute description the schema does not define makes the item Undefined (RFC 4511 4.5.1.7), unless the
     * server stores such types and the item only asks for a present or equal value.
     */
    public function attributeIsRecognized(FilterAttributeInterface $filter): bool
    {
        $description = $filter->getAttribute();

        // An extensibleMatch may name no type at all.
        return $description === null
            || $this->recognizedDescriptions->for($description)
            || $this->undefinedTypes->matchesByOctets($filter);
    }

    /**
     * An assertion value that does not conform to the type's syntax makes the item Undefined (RFC 4511 4.5.1.7).
     */
    public function assertionSyntaxIsValid(AttributeValueAssertionInterface $filter): bool
    {
        return $this->conformingValues->for($filter->getAttribute())->for($filter->getValue());
    }

    /**
     * RFC 4511 4.5.1.7.7: the rule determines the assertion syntax, and naming none makes the item an equality match.
     */
    public function ruleAssertionIsValid(MatchingRuleFilter $filter): bool
    {
        $rule = $filter->getMatchingRule();
        $attribute = $filter->getAttribute();

        if ($rule !== null) {
            return $this->ruleConformingValues->for($rule)->for($filter->getValue());
        }

        return $attribute === null || $this->validAssertions->for($attribute)->for($filter->getValue());
    }

    /**
     * A value that does not conform to the type's syntax, or an OID naming a descriptor the schema does not define, is
     * Undefined (RFC 4511 4.5.1.7, RFC 4517 §4.2.26).
     */
    public function assertionIsValid(AttributeValueAssertionInterface $filter): bool
    {
        return $this->validAssertions->for($filter->getAttribute())->for($filter->getValue());
    }

    private function schemaDefines(string $attributeDescription): bool
    {
        // RFC 4511 4.5.1.7: a malformed description makes its item Undefined.
        if (!Attribute::isValidDescription($attributeDescription)) {
            return false;
        }

        // Found only for the entries a search returns, leaving a filter unable to tell whether one matches.
        if (self::describesPolicyInEffect($attributeDescription)) {
            return false;
        }

        return self::describesAnyDerivedAttribute($attributeDescription)
            || $this->schema->getAttributeType(Attribute::normalizeName($attributeDescription)) !== null;
    }

    private function ruleValueConforms(
        string $rule,
        string $value,
    ): bool {
        $matchingRule = $this->schema->getMatchingRule($rule);
        $syntaxOid = $matchingRule?->syntaxOid;

        $conforms = $syntaxOid === null || $this->syntaxResolver->conformsToSyntax(
            $syntaxOid,
            $value,
        );
        if (!$conforms) {
            return false;
        }

        // RFC 4517 §4.2.26 holds for the rule however the item names it, as it does for equality.
        return $matchingRule?->oid !== MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH
            || $this->namesKnownOid($value);
    }

    private function assertionValueIsValid(
        string $attribute,
        string $value,
    ): bool {
        $conforms = $this->syntaxResolver->conforms(
            $attribute,
            $value,
        );

        if (!$conforms) {
            return false;
        }

        return $this->descriptorIsResolvable(
            $attribute,
            $value,
        );
    }

    private function descriptorIsResolvable(
        string $attribute,
        string $value,
    ): bool {
        $equalityOid = $this->schema->getEqualityRuleOid(Attribute::normalizeName($attribute));

        if ($equalityOid !== MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH) {
            return true;
        }

        return $this->namesKnownOid($value);
    }

    /**
     * Only the descr form has to be recognized; a numeric OID names itself whether the schema defines it or not.
     */
    private function namesKnownOid(string $value): bool
    {
        return OidSyntaxValidator::isNumericForm($value)
            || $this->schema->oidFor($value) !== null;
    }

    /**
     * Yes-or-no answers kept by attribute description or rule, and then by value.
     *
     * @param Closure(string, string): bool $check
     * @return BoundedMemo<string, BoundedMemo<string, bool>>
     */
    private static function answersByValue(Closure $check): BoundedMemo
    {
        return new BoundedMemo(
            self::MAX_REMEMBERED_NAMES,
            MemoScope::Process,
            static fn(string $name): BoundedMemo => new BoundedMemo(
                self::MAX_REMEMBERED_VALUES,
                MemoScope::Process,
                static fn(string $value): bool => $check(
                    $name,
                    $value,
                ),
            ),
        );
    }
}
