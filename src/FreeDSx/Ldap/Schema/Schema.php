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

namespace FreeDSx\Ldap\Schema;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;
use FreeDSx\Ldap\Schema\Definition\LdapSyntax;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\NamedDefinitionInterface;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\ObjectIdentifierComparator;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Server\Utility\Memo\ArrayAccessMemo;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;

/**
 * Registry of schema definitions; built incrementally via add*() methods.
 *
 * @api
 */
final class Schema
{
    /**
     * Equality rules that ignore case, so a case-folded comparison is equivalent to them.
     */
    private const CASE_INSENSITIVE_EQUALITY_OIDS = [
        MatchingRuleOid::OID_CASE_IGNORE_MATCH,
        MatchingRuleOid::OID_CASE_IGNORE_IA5_MATCH,
    ];

    /**
     * Value syntaxes whose values are binary data rather than text.
     */
    private const BINARY_SYNTAX_OIDS = [
        SyntaxOid::OID_AUDIO,
        SyntaxOid::OID_BINARY,
        SyntaxOid::OID_CERTIFICATE,
        SyntaxOid::OID_CERTIFICATE_LIST,
        SyntaxOid::OID_CERTIFICATE_PAIR,
        SyntaxOid::OID_FAX,
        SyntaxOid::OID_JPEG,
        SyntaxOid::OID_OCTET_STRING,
        SyntaxOid::OID_SUPPORTED_ALGORITHM,
    ];

    private const MAX_REMEMBERED_DESCRIPTIONS = 1024;

    /**
     * Subtype answers are kept for this many descriptions asked about, as filters and selections name them.
     */
    private const MAX_ASKED_DESCRIPTIONS = 64;

    /**
     * Subtype answers are kept for this many stored descriptions per description asked about.
     */
    private const MAX_STORED_DESCRIPTIONS = 128;

    /**
     * Rules RFC 4517 and RFC 4530 define as ordering rules.
     */
    private const STANDARD_ORDERING_OIDS = [
        MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
        MatchingRuleOid::OID_CASE_EXACT_ORDERING_MATCH,
        MatchingRuleOid::OID_NUMERIC_STRING_ORDERING_MATCH,
        MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
        MatchingRuleOid::OID_GENERALIZED_TIME_ORDERING_MATCH,
        MatchingRuleOid::OID_UUID_ORDERING_MATCH,
    ];

    /**
     * @var array<string, AttributeType>
     */
    private array $attributeTypes = [];

    /**
     * Every OID named as a SUP, built on first use and dropped whenever the type set changes.
     *
     * @var array<string, true>|null
     */
    private ?array $superTypeOids = null;

    /**
     * Every ordering rule OID, built on first use and dropped whenever the type or rule set changes.
     *
     * @var array<string, true>|null
     */
    private ?array $orderingRuleOids = null;

    /**
     * The primary name of every secret type, built on first use and dropped whenever the type set changes.
     *
     * @var list<string>|null
     */
    private ?array $secretAttributeNames = null;

    /**
     * Whether each description seen names a confidential type, dropped whenever the type set changes.
     *
     * @var ArrayAccessMemo<bool>
     */
    private ArrayAccessMemo $confidentialDescriptions;

    /**
     * Whether each description seen names a type with operational usage, dropped whenever the type set changes.
     *
     * @var BoundedMemo<string, bool>
     */
    private BoundedMemo $operationalDescriptions;

    /**
     * Whether each pair of descriptions seen is a subtype pair, by the one asked about then by the stored one.
     *
     * @var ArrayAccessMemo<ArrayAccessMemo<bool>>
     */
    private ArrayAccessMemo $subtypeDescriptions;

    /**
     * The names and OIDs each type seen covers through its subtypes, dropped whenever the type set changes.
     *
     * @var BoundedMemo<string, array<string, true>>
     */
    private BoundedMemo $subtypeNames;

    /**
     * The lowercased primary names each supertype seen covers, dropped whenever the type set changes.
     *
     * @var BoundedMemo<string, list<string>>
     */
    private BoundedMemo $subtypePrimaryNames;

    /**
     * An empty memo of stored descriptions, copied for each description asked about.
     *
     * @var ArrayAccessMemo<bool>
     */
    private ArrayAccessMemo $noStoredDescriptions;

    /**
     * Bound to this schema, so it is built once rather than per lookup.
     */
    private ?ObjectIdentifierComparator $objectIdentifierComparator = null;

    /**
     * @var array<string, ObjectClass>
     */
    private array $objectClasses = [];

    /**
     * @var array<string, MatchingRule>
     */
    private array $matchingRules = [];

    /**
     * @var array<string, LdapSyntax>
     */
    private array $ldapSyntaxes = [];

    public function __construct()
    {
        $this->noStoredDescriptions = new ArrayAccessMemo(
            self::MAX_STORED_DESCRIPTIONS,
            MemoScope::Process,
        );
        $this->forgetDescriptions();
    }

    /**
     * A copy remembers nothing its original did, and resolves OID names against its own definitions.
     */
    public function __clone()
    {
        $this->forgetDescriptions();
        $this->objectIdentifierComparator = null;
    }

    public function addAttributeType(AttributeType $type): static
    {
        $this->attributeTypes[$type->oid] = $type;
        foreach ($type->names as $name) {
            $this->attributeTypes[strtolower($name)] = $type;
        }
        $this->superTypeOids = null;
        $this->orderingRuleOids = null;
        $this->secretAttributeNames = null;
        $this->forgetDescriptions();

        return $this;
    }

    public function addObjectClass(ObjectClass $class): static
    {
        $this->objectClasses[$class->oid] = $class;
        foreach ($class->names as $name) {
            $this->objectClasses[strtolower($name)] = $class;
        }

        return $this;
    }

    public function addMatchingRule(MatchingRule $rule): static
    {
        $this->matchingRules[$rule->oid] = $rule;
        foreach ($rule->names as $name) {
            $this->matchingRules[strtolower($name)] = $rule;
        }
        $this->orderingRuleOids = null;

        return $this;
    }

    public function addSyntax(LdapSyntax $syntax): static
    {
        $this->ldapSyntaxes[$syntax->oid] = $syntax;

        return $this;
    }

    public function getAttributeType(string $nameOrOid): ?AttributeType
    {
        return $this->attributeTypes[$nameOrOid]
            ?? $this->attributeTypes[strtolower($nameOrOid)]
            ?? null;
    }

    /**
     * Whether a description names a type marked confidential.
     *
     * @internal
     */
    public function isConfidential(string $description): bool
    {
        return $this->confidentialDescriptions->answers[$description] ?? $this->confidentialDescriptions->remember(
            $description,
            $this->describesConfidentialType($description),
        );
    }

    /**
     * Whether a description names a type marked secret.
     *
     * @internal
     */
    public function isSecret(string $description): bool
    {
        return $this->getAttributeType(Attribute::normalizeName($description))?->isSecret() === true;
    }

    /**
     * The primary names of the types marked secret.
     *
     * @return list<string>
     *
     * @internal
     */
    public function secretAttributeNames(): array
    {
        if ($this->secretAttributeNames !== null) {
            return $this->secretAttributeNames;
        }
        $this->secretAttributeNames = [];

        foreach ($this->getAttributeTypes() as $type) {
            if ($type->isSecret()) {
                $this->secretAttributeNames[] = $type->primaryName();
            }
        }

        return $this->secretAttributeNames;
    }

    /**
     * Whether a description names a type with operational usage, which an undefined type never has.
     *
     * @internal
     */
    public function isOperational(string $description): bool
    {
        return $this->operationalDescriptions->for($description);
    }

    /**
     * Whether the attribute orders numerically.
     */
    public function isIntegerOrdered(string $nameOrOid): ?bool
    {
        if ($this->getAttributeType($nameOrOid) === null) {
            return null;
        }

        $orderingOid = $this->getOrderingRuleOid($nameOrOid);

        if ($orderingOid !== null) {
            return $orderingOid === MatchingRuleOid::OID_INTEGER_ORDERING_MATCH;
        }

        return $this->getSyntaxOid($nameOrOid) === SyntaxOid::OID_INTEGER;
    }

    /**
     * The effective EQUALITY rule OID, walking the SUP chain when the type declares none directly.
     */
    public function getEqualityRuleOid(string $nameOrOid): ?string
    {
        return $this->inheritedRuleOid(
            $nameOrOid,
            static fn(AttributeType $type): ?string => $type->equalityOid,
        );
    }

    /**
     * The effective ORDERING rule OID, walking the SUP chain when the type declares none directly.
     */
    public function getOrderingRuleOid(string $nameOrOid): ?string
    {
        return $this->inheritedRuleOid(
            $nameOrOid,
            static fn(AttributeType $type): ?string => $type->orderingOid,
        );
    }

    /**
     * The effective SUBSTR rule OID, walking the SUP chain when the type declares none directly.
     */
    public function getSubstringRuleOid(string $nameOrOid): ?string
    {
        return $this->inheritedRuleOid(
            $nameOrOid,
            static fn(AttributeType $type): ?string => $type->substringOid,
        );
    }

    /**
     * The effective SYNTAX OID, walking the SUP chain when the type declares none directly.
     */
    public function getSyntaxOid(string $nameOrOid): ?string
    {
        return $this->inheritedValue(
            $nameOrOid,
            static fn(AttributeType $type): ?string => $type->syntaxOid,
        );
    }

    /**
     * Whether one attribute type is the other, or descends from it through the SUP chain.
     *
     * Either side may be given as an OID or any of the names the type is known by.
     */
    public function isTypeOrSubtypeOf(
        string $nameOrOid,
        string $ofNameOrOid,
    ): bool {
        $type = $this->getAttributeType($nameOrOid);
        $of = $this->getAttributeType($ofNameOrOid);

        if ($type === null || $of === null) {
            return false;
        }

        $seen = [];
        while ($type !== null) {
            if ($type->oid === $of->oid) {
                return true;
            }
            if ($type->superTypeOid === null || isset($seen[$type->superTypeOid])) {
                return false;
            }
            $seen[$type->superTypeOid] = true;
            $type = $this->getAttributeType($type->superTypeOid);
        }

        return false;
    }

    /**
     * Whether one attribute description is the other, or a subtype of it (RFC 4512 2.5.2.1, 2.5.3).
     */
    public function isDescriptionSubtypeOf(
        string $description,
        string $ofDescription,
    ): bool {
        $stored = $this->subtypeDescriptions->answers[$ofDescription] ?? $this->subtypeDescriptions->remember(
            $ofDescription,
            clone $this->noStoredDescriptions,
        );

        return $stored->answers[$description] ?? $stored->remember(
            $description,
            $this->decideDescriptionSubtypeOf(
                $description,
                $ofDescription,
            ),
        );
    }

    /**
     * The lowercased names and OIDs of the type and of every type descending from it (RFC 4512 2.5.3).
     *
     * @return array<string, true>
     */
    public function typeAndSubtypeNames(string $nameOrOid): array
    {
        return $this->subtypeNames->for(Attribute::normalizeName($nameOrOid));
    }

    /**
     * The lowercased primary names of a supertype and every type descending from it, or empty when none descend.
     *
     * @return list<string>
     */
    public function typeAndSubtypePrimaryNames(string $nameOrOid): array
    {
        return $this->subtypePrimaryNames->for(Attribute::normalizeName($nameOrOid));
    }

    /**
     * Whether any other attribute type names this one as its SUP, so an assertion on it must also cover theirs.
     */
    public function hasSubtypes(string $nameOrOid): bool
    {
        $attributeType = $this->getAttributeType($nameOrOid);

        if ($attributeType === null) {
            return false;
        }

        if ($this->superTypeOids === null) {
            $oids = [];
            foreach ($this->attributeTypes as $type) {
                if ($type->superTypeOid === null) {
                    continue;
                }
                $super = $this->getAttributeType($type->superTypeOid);
                $oids[$super !== null ? $super->oid : $type->superTypeOid] = true;
            }
            $this->superTypeOids = $oids;
        }

        return isset($this->superTypeOids[$attributeType->oid]);
    }

    /**
     * Whether the rule is a standard ordering rule or one an attribute type names as its ORDERING.
     */
    public function isOrderingRule(string $ruleNameOrOid): bool
    {
        $rule = $this->getMatchingRule($ruleNameOrOid);
        if ($rule === null) {
            return false;
        }
        $this->orderingRuleOids ??= $this->collectOrderingRuleOids();

        return isset($this->orderingRuleOids[$rule->oid]);
    }

    /**
     * Whether the rule asserts a substring pattern rather than a whole value (RFC 4517 §3.3.30).
     */
    public function isSubstringRule(string $ruleNameOrOid): bool
    {
        return $this->getMatchingRule($ruleNameOrOid)?->syntaxOid === SyntaxOid::OID_SUBSTRING_ASSERTION;
    }

    /**
     * Whether the attribute's syntax, its own or one it inherits, holds binary data rather than text.
     */
    public function hasBinarySyntax(string $nameOrOid): bool
    {
        return in_array(
            $this->getSyntaxOid($nameOrOid),
            self::BINARY_SYNTAX_OIDS,
            true,
        );
    }

    /**
     * Whether the attribute matches without regard to case, or null when it is not defined here.
     */
    public function isCaseInsensitiveMatched(string $nameOrOid): ?bool
    {
        $equalityOid = $this->getEqualityRuleOid($nameOrOid);

        if ($equalityOid === null) {
            return null;
        }

        return in_array(
            $equalityOid,
            self::CASE_INSENSITIVE_EQUALITY_OIDS,
            true,
        );
    }

    /**
     * The OID a descriptor aliases (RFC 4512 §1.4), or null when nothing here defines it.
     */
    public function oidFor(string $nameOrOid): ?string
    {
        return $this->getObjectClass($nameOrOid)->oid
            ?? $this->getAttributeType($nameOrOid)->oid
            ?? $this->getMatchingRule($nameOrOid)?->oid;
    }

    /**
     * Every spelling that resolves to one object identifier, so a store comparing text can still be asked about it.
     *
     * @return list<string>|null null when nothing here defines the value
     */
    public function oidSpellings(string $nameOrOid): ?array
    {
        $names = $this->getObjectClass($nameOrOid)->names
            ?? $this->getAttributeType($nameOrOid)->names
            ?? $this->getMatchingRule($nameOrOid)?->names;
        $oid = $this->oidFor($nameOrOid);

        if ($oid === null) {
            return null;
        }

        // A name that another kind of definition claims first resolves elsewhere and is left out.
        return array_values(array_unique(array_filter(
            [$oid, ...($names ?? [])],
            fn(string $spelling): bool => $this->oidFor($spelling) === $oid,
        )));
    }

    /**
     * The primary name of an attribute type, or the spelling as given when it is unknown or differs only by case.
     */
    public function canonicalAttributeName(string $nameOrOid): string
    {
        // RFC 4512 §2.5 lets an alias or the numeric OID name the type.
        return self::primarySpelling(
            $this->getAttributeType($nameOrOid),
            $nameOrOid,
        );
    }

    /**
     * The primary name of the definition an object identifier value names, or the value as given when unknown or a case variant.
     */
    public function canonicalObjectIdentifier(string $nameOrOid): string
    {
        return self::primarySpelling(
            $this->getObjectClass($nameOrOid)
                ?? $this->getAttributeType($nameOrOid)
                ?? $this->getMatchingRule($nameOrOid),
            $nameOrOid,
        );
    }

    public function getObjectClass(string $nameOrOid): ?ObjectClass
    {
        return $this->objectClasses[$nameOrOid]
            ?? $this->objectClasses[strtolower($nameOrOid)]
            ?? null;
    }

    public function getMatchingRule(string $nameOrOid): ?MatchingRule
    {
        return $this->matchingRules[$nameOrOid]
            ?? $this->matchingRules[strtolower($nameOrOid)]
            ?? null;
    }

    public function getSyntax(string $oid): ?LdapSyntax
    {
        return $this->ldapSyntaxes[$oid] ?? null;
    }

    public function getComparator(string $ruleNameOrOid): ?MatchingRuleComparatorInterface
    {
        $rule = $this->getMatchingRule($ruleNameOrOid);

        if ($rule === null) {
            return null;
        }

        // Resolving a descriptor needs the schema, which does not exist yet when the rule is parsed.
        if ($rule->oid === MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH) {
            return $this->objectIdentifierComparator ??= new ObjectIdentifierComparator($this);
        }

        return $rule->comparator;
    }

    /**
     * @return list<AttributeType>
     */
    public function getAttributeTypes(): array
    {
        return $this->uniqueObjects($this->attributeTypes);
    }

    /**
     * @return list<ObjectClass>
     */
    public function getObjectClasses(): array
    {
        return $this->uniqueObjects($this->objectClasses);
    }

    /**
     * @return list<MatchingRule>
     */
    public function getMatchingRules(): array
    {
        return $this->uniqueObjects($this->matchingRules);
    }

    /**
     * @return list<LdapSyntax>
     */
    public function getLdapSyntaxes(): array
    {
        return array_values($this->ldapSyntaxes);
    }

    /**
     * Merges another schema into a new instance; definitions from $other override on OID/name collision.
     *
     * Vendor extensions the incoming definition omits are carried forward, so merging schema parsed from another
     * directory cannot silently drop protections such as X-CONFIDENTIAL. Override an extension by giving it a
     * different value rather than by omitting it.
     */
    public function merge(Schema $other): static
    {
        $merged = clone $this;
        foreach ($other->getAttributeTypes() as $type) {
            $merged->addAttributeType($this->carriedAttributeType($type));
        }
        foreach ($other->getObjectClasses() as $class) {
            $merged->addObjectClass($this->carriedObjectClass($class));
        }
        foreach ($other->getMatchingRules() as $rule) {
            $merged->addMatchingRule($this->carriedMatchingRule($rule));
        }
        foreach ($other->getLdapSyntaxes() as $syntax) {
            $merged->addSyntax($this->carriedSyntax($syntax));
        }

        return $merged;
    }

    /**
     * @return array<string, true>
     */
    private function collectOrderingRuleOids(): array
    {
        $oids = array_fill_keys(
            self::STANDARD_ORDERING_OIDS,
            true,
        );

        foreach ($this->attributeTypes as $type) {
            if ($type->orderingOid === null) {
                continue;
            }
            $oids[$this->ruleOid($type->orderingOid)] = true;
        }

        return $oids;
    }

    private static function primarySpelling(
        ?NamedDefinitionInterface $definition,
        string $nameOrOid,
    ): string {
        if ($definition === null) {
            return $nameOrOid;
        }
        $primary = $definition->primaryName();

        return strcasecmp($primary, $nameOrOid) === 0
            ? $nameOrOid
            : $primary;
    }

    private function decideDescriptionSubtypeOf(
        string $description,
        string $ofDescription,
    ): bool {
        $type = Attribute::normalizeName($description);
        $ofType = Attribute::normalizeName($ofDescription);

        if ($type !== $ofType && !$this->isTypeOrSubtypeOf($type, $ofType)) {
            return false;
        }

        return self::optionsCover(
            $description,
            $ofDescription,
        );
    }

    /**
     * The given spelling is kept even when the schema does not define it, as a type always covers itself.
     *
     * @return array<string, true>
     */
    private function collectSubtypeNames(string $type): array
    {
        $names = [$type => true];

        foreach ($this->uniqueObjects($this->attributeTypes) as $candidate) {
            if (!$this->isTypeOrSubtypeOf($candidate->oid, $type)) {
                continue;
            }
            $names[strtolower($candidate->oid)] = true;

            foreach ($candidate->names as $name) {
                $names[strtolower($name)] = true;
            }
        }

        return $names;
    }

    /**
     * Primary names of a supertype and every type descending from it, with the supertype first.
     *
     * @return list<string>
     */
    private function collectSubtypePrimaryNames(string $type): array
    {
        if (!$this->hasSubtypes($type)) {
            return [];
        }
        $root = $this->getAttributeType($type);

        if ($root === null) {
            return [];
        }
        $names = [strtolower($root->primaryName()) => true];

        foreach ($this->uniqueObjects($this->attributeTypes) as $candidate) {
            if (!$this->isTypeOrSubtypeOf($candidate->oid, $root->oid)) {
                continue;
            }
            $names[strtolower($candidate->primaryName())] = true;
        }

        return array_keys($names);
    }

    /**
     * Whether every option the wanted description carries is also carried by the one being tested.
     */
    private static function optionsCover(
        string $description,
        string $ofDescription,
    ): bool {
        $wanted = (new Attribute($ofDescription))->getOptions();
        if ($wanted->count() === 0) {
            return true;
        }

        $held = (new Attribute($description))->getOptions();
        foreach ($wanted as $option) {
            if (!$held->has($option)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param callable(AttributeType): ?string $declaredRule
     */
    private function inheritedRuleOid(
        string $nameOrOid,
        callable $declaredRule,
    ): ?string {
        $rule = $this->inheritedValue(
            $nameOrOid,
            $declaredRule,
        );

        return $rule === null
            ? null
            : $this->ruleOid($rule);
    }

    private function ruleOid(string $nameOrOid): string
    {
        // RFC 4512 §4.1.2 lets a type give its rules by name.
        return $this->getMatchingRule($nameOrOid)->oid ?? $nameOrOid;
    }

    /**
     * The first value the accessor finds walking up from the type, per the inheritance RFC 4512 §2.5.1 defines.
     *
     * @param callable(AttributeType): ?string $declaredValue
     */
    private function inheritedValue(
        string $nameOrOid,
        callable $declaredValue,
    ): ?string {
        $attributeType = $this->getAttributeType($nameOrOid);
        $seen = [];

        while ($attributeType !== null && !isset($seen[$attributeType->oid])) {
            $value = $declaredValue($attributeType);

            if ($value !== null) {
                return $value;
            }

            $seen[$attributeType->oid] = true;
            $attributeType = $attributeType->superTypeOid !== null
                ? $this->getAttributeType($attributeType->superTypeOid)
                : null;
        }

        return null;
    }

    private function carriedAttributeType(AttributeType $incoming): AttributeType
    {
        $existing = $this->getAttributeType($incoming->oid);

        if ($existing === null || $existing->extensions === []) {
            return $incoming;
        }

        return $incoming->withExtensions($incoming->extensions + $existing->extensions);
    }

    private function carriedObjectClass(ObjectClass $incoming): ObjectClass
    {
        $existing = $this->getObjectClass($incoming->oid);

        if ($existing === null || $existing->extensions === []) {
            return $incoming;
        }

        return $incoming->withExtensions($incoming->extensions + $existing->extensions);
    }

    private function carriedMatchingRule(MatchingRule $incoming): MatchingRule
    {
        $existing = $this->getMatchingRule($incoming->oid);

        if ($existing === null || $existing->extensions === []) {
            return $incoming;
        }

        return $incoming->withExtensions($incoming->extensions + $existing->extensions);
    }

    private function carriedSyntax(LdapSyntax $incoming): LdapSyntax
    {
        $existing = $this->getSyntax($incoming->oid);

        if ($existing === null || $existing->extensions === []) {
            return $incoming;
        }

        return $incoming->withExtensions($incoming->extensions + $existing->extensions);
    }

    /**
     * Deduplicates an array of objects by identity, preserving insertion order.
     *
     * @template T of object
     * @param array<string, T> $map
     * @return list<T>
     */
    private function uniqueObjects(array $map): array
    {
        $seen = [];
        $result = [];
        foreach ($map as $object) {
            $id = spl_object_id($object);
            if (isset($seen[$id])) {
                continue;
            }
            $seen[$id] = true;
            $result[] = $object;
        }

        return $result;
    }

    private function forgetDescriptions(): void
    {
        $this->confidentialDescriptions = new ArrayAccessMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
        );
        $this->operationalDescriptions = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            $this->describesOperationalType(...),
        );
        $this->subtypeDescriptions = new ArrayAccessMemo(
            self::MAX_ASKED_DESCRIPTIONS,
            MemoScope::Process,
        );
        $this->subtypeNames = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            $this->collectSubtypeNames(...),
        );
        $this->subtypePrimaryNames = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            $this->collectSubtypePrimaryNames(...),
        );
    }

    private function describesConfidentialType(string $description): bool
    {
        return $this->getAttributeType(Attribute::normalizeName($description))?->isConfidential() === true;
    }

    private function describesOperationalType(string $description): bool
    {
        $usage = $this->getAttributeType(Attribute::normalizeName($description))?->usage;

        return $usage !== null && $usage !== AttributeUsage::UserApplications;
    }
}
