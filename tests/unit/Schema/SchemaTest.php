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

namespace Tests\Unit\FreeDSx\Ldap\Schema;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;
use FreeDSx\Ldap\Schema\Definition\LdapSyntax;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SchemaTest extends TestCase
{
    private Schema $subject;

    private AttributeType $cn;

    private ObjectClass $person;

    private MatchingRule $caseIgnore;

    private LdapSyntax $dirString;

    protected function setUp(): void
    {
        $this->subject = new Schema();

        $this->cn = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn', 'commonName'],
        );
        $this->person = new ObjectClass(
            oid: '2.5.6.6',
            names: ['person'],
        );
        $this->caseIgnore = new MatchingRule(
            oid: '2.5.13.2',
            names: ['caseIgnoreMatch'],
            syntaxOid: '1.3.6.1.4.1.1466.115.121.1.15',
            comparator: new CaseIgnoreComparator(),
        );
        $this->dirString = new LdapSyntax(
            oid: '1.3.6.1.4.1.1466.115.121.1.15',
            desc: 'Directory String',
        );
    }

    public function test_canonical_attribute_name_spells_an_alias_by_the_primary_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            'cn',
            $this->subject->canonicalAttributeName('COMMONNAME'),
        );
    }

    public function test_canonical_attribute_name_spells_a_numeric_oid_by_the_primary_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            'cn',
            $this->subject->canonicalAttributeName('2.5.4.3'),
        );
    }

    public function test_canonical_attribute_name_keeps_a_case_variant_of_the_primary_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            'CN',
            $this->subject->canonicalAttributeName('CN'),
        );
    }

    public function test_canonical_attribute_name_keeps_an_unknown_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            'shoeSize',
            $this->subject->canonicalAttributeName('shoeSize'),
        );
    }

    public function test_add_and_get_attribute_type_by_oid(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            $this->cn,
            $this->subject->getAttributeType('2.5.4.3'),
        );
    }

    public function test_add_and_get_attribute_type_by_primary_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            $this->cn,
            $this->subject->getAttributeType('cn'),
        );
    }

    public function test_add_and_get_attribute_type_by_alias(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            $this->cn,
            $this->subject->getAttributeType('commonName'),
        );
    }

    public function test_get_attribute_type_case_insensitive(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            $this->cn,
            $this->subject->getAttributeType('CN'),
        );
        self::assertSame(
            $this->cn,
            $this->subject->getAttributeType('CommonName'),
        );
    }

    public function test_get_attribute_type_returns_null_when_not_found(): void
    {
        self::assertNull($this->subject->getAttributeType('sn'));
    }

    public function test_add_and_get_object_class_by_oid(): void
    {
        $this->subject->addObjectClass($this->person);

        self::assertSame(
            $this->person,
            $this->subject->getObjectClass('2.5.6.6'),
        );
    }

    public function test_add_and_get_object_class_by_name(): void
    {
        $this->subject->addObjectClass($this->person);

        self::assertSame(
            $this->person,
            $this->subject->getObjectClass('person'),
        );
    }

    public function test_get_object_class_case_insensitive(): void
    {
        $this->subject->addObjectClass($this->person);

        self::assertSame(
            $this->person,
            $this->subject->getObjectClass('Person'),
        );
    }

    public function test_get_object_class_returns_null_when_not_found(): void
    {
        self::assertNull($this->subject->getObjectClass('inetOrgPerson'));
    }

    public function test_add_and_get_matching_rule_by_oid(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);

        self::assertSame(
            $this->caseIgnore,
            $this->subject->getMatchingRule('2.5.13.2'),
        );
    }

    public function test_add_and_get_matching_rule_by_name(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);

        self::assertSame(
            $this->caseIgnore,
            $this->subject->getMatchingRule('caseIgnoreMatch'),
        );
    }

    public function test_get_matching_rule_returns_null_when_not_found(): void
    {
        self::assertNull($this->subject->getMatchingRule('caseExactMatch'));
    }

    public function test_add_and_get_syntax_by_oid(): void
    {
        $this->subject->addSyntax($this->dirString);

        self::assertSame(
            $this->dirString,
            $this->subject->getSyntax('1.3.6.1.4.1.1466.115.121.1.15'),
        );
    }

    public function test_get_syntax_returns_null_when_not_found(): void
    {
        self::assertNull($this->subject->getSyntax('1.3.6.1.4.1.1466.115.121.1.27'));
    }

    public function test_get_comparator_returns_comparator_for_registered_rule(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);

        self::assertInstanceOf(
            CaseIgnoreComparator::class,
            $this->subject->getComparator('2.5.13.2'),
        );
    }

    public function test_get_comparator_returns_null_for_unknown_rule(): void
    {
        self::assertNull($this->subject->getComparator('2.5.13.99'));
    }

    public function test_get_attribute_types_returns_unique_list(): void
    {
        $this->subject->addAttributeType($this->cn);

        $types = $this->subject->getAttributeTypes();

        self::assertCount(1, $types);
        self::assertSame(
            $this->cn,
            $types[0],
        );
    }

    public function test_get_object_classes_returns_unique_list(): void
    {
        $this->subject->addObjectClass($this->person);

        $classes = $this->subject->getObjectClasses();

        self::assertCount(1, $classes);
        self::assertSame(
            $this->person,
            $classes[0],
        );
    }

    public function test_get_matching_rules_returns_unique_list(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);

        $rules = $this->subject->getMatchingRules();

        self::assertCount(1, $rules);
        self::assertSame(
            $this->caseIgnore,
            $rules[0],
        );
    }

    public function test_merge_combines_definitions(): void
    {
        $this->subject->addAttributeType($this->cn);

        $other = (new Schema())->addObjectClass($this->person);
        $merged = $this->subject->merge($other);

        self::assertSame(
            $this->cn,
            $merged->getAttributeType('cn'),
        );
        self::assertSame(
            $this->person,
            $merged->getObjectClass('person'),
        );
    }

    public function test_merge_does_not_mutate_original(): void
    {
        $this->subject->addAttributeType($this->cn);

        $other = (new Schema())->addObjectClass($this->person);
        $this->subject->merge($other);

        self::assertNull($this->subject->getObjectClass('person'));
    }

    public function test_merge_other_overrides_on_collision(): void
    {
        $original = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            desc: 'original',
        );
        $override = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            desc: 'override',
        );
        $this->subject->addAttributeType($original);

        $other = (new Schema())->addAttributeType($override);
        $merged = $this->subject->merge($other);

        self::assertSame(
            'override',
            $merged->getAttributeType('cn')?->desc,
        );
    }

    public function test_merge_carries_forward_an_extension_the_incoming_definition_omits(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        $other = (new Schema())->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            desc: 'from another directory',
        ));
        $userPassword = $this->subject->merge($other)
            ->getAttributeType('userPassword');

        self::assertNotNull($userPassword);
        self::assertTrue($userPassword->isConfidential());
        self::assertSame(
            'from another directory',
            $userPassword->desc,
        );
    }

    public function test_the_spellings_of_an_identifier_are_its_oid_and_every_name(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertSame(
            ['2.5.4.3', 'cn', 'commonName'],
            $this->subject->oidSpellings('commonName'),
        );
    }

    public function test_a_name_another_kind_of_definition_claims_first_is_not_a_spelling(): void
    {
        $this->subject->addObjectClass(new ObjectClass(
            oid: '1.1.1',
            names: ['shared'],
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.1.2',
            names: ['shared'],
        ));

        self::assertSame(
            ['1.1.2'],
            $this->subject->oidSpellings('1.1.2'),
        );
        self::assertSame(
            ['1.1.1', 'shared'],
            $this->subject->oidSpellings('1.1.1'),
        );
    }

    public function test_a_confidential_type_is_recognized_however_its_description_is_spelled(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $this->subject->addAttributeType($this->cn);

        foreach (['userPassword', 'USERPASSWORD', 'userPassword;binary', '2.5.4.35'] as $description) {
            self::assertTrue(
                $this->subject->isConfidential($description),
                $description,
            );
        }
        self::assertFalse($this->subject->isConfidential('cn'));
        self::assertFalse($this->subject->isConfidential('unknownType'));
    }

    public function test_a_type_redefined_as_confidential_is_recognized_once_it_is_added(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
        ));

        self::assertFalse($this->subject->isConfidential('userPassword'));

        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        self::assertTrue($this->subject->isConfidential('userPassword'));
    }

    public function test_a_secret_type_is_named_once_it_is_added(): void
    {
        $before = $this->subject->secretAttributeNames();

        $this->subject->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.20.6',
            names: ['acmePin'],
            extensions: [AttributeType::EXTENSION_SECRET => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        self::assertSame(
            [...$before, 'acmePin'],
            $this->subject->secretAttributeNames(),
        );
    }

    public function test_merge_lets_the_incoming_definition_override_an_extension_value(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        $other = (new Schema())->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => ['FALSE']],
        ));
        $merged = $this->subject->merge($other);

        self::assertFalse($merged->getAttributeType('userPassword')?->isConfidential());
    }

    public function test_merge_leaves_a_definition_alone_when_nothing_it_replaces_has_extensions(): void
    {
        $this->subject->addAttributeType($this->cn);

        $override = new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            extensions: ['X-ORIGIN' => ['RFC 4519']],
        );
        $merged = $this->subject->merge((new Schema())->addAttributeType($override));

        self::assertSame(
            $override,
            $merged->getAttributeType('cn'),
        );
    }

    public function test_fluent_add_methods_return_same_instance(): void
    {
        $schema = new Schema();

        self::assertSame(
            $schema,
            $schema->addAttributeType($this->cn),
        );
        self::assertSame(
            $schema,
            $schema->addObjectClass($this->person),
        );
        self::assertSame(
            $schema,
            $schema->addMatchingRule($this->caseIgnore),
        );
        self::assertSame(
            $schema,
            $schema->addSyntax($this->dirString),
        );
    }

    public function test_is_integer_ordered_is_null_for_an_unknown_attribute(): void
    {
        self::assertNull($this->subject->isIntegerOrdered('doesNotExist'));
    }

    public function test_is_integer_ordered_is_true_for_an_explicit_integer_ordering_rule(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.4',
            names: ['explicitInt'],
            orderingOid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));

        self::assertTrue($this->subject->isIntegerOrdered('explicitInt'));
    }

    public function test_is_integer_ordered_is_inferred_from_integer_syntax_without_an_ordering_rule(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.5',
            names: ['syntaxInt'],
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));

        self::assertTrue($this->subject->isIntegerOrdered('syntaxInt'));
    }

    public function test_is_integer_ordered_lets_an_explicit_ordering_rule_win_over_the_syntax(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.6',
            names: ['stringOrdered'],
            orderingOid: MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));

        self::assertFalse($this->subject->isIntegerOrdered('stringOrdered'));
    }

    public function test_equality_rule_oid_is_taken_from_the_supertype_when_the_type_declares_none(): void
    {
        $this->seedSupertypeChain();

        self::assertSame(
            MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
            $this->subject->getEqualityRuleOid('subordinate'),
        );
    }

    public function test_equality_rule_oid_prefers_the_rule_the_type_declares_itself(): void
    {
        $this->seedSupertypeChain();
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.11',
            names: ['ownRule'],
            equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            superTypeOid: '1.2.3.10',
        ));

        self::assertSame(
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            $this->subject->getEqualityRuleOid('ownRule'),
        );
    }

    public function test_equality_rule_oid_is_null_when_no_type_in_the_chain_declares_one(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.13',
            names: ['ruleless'],
        ));

        self::assertNull($this->subject->getEqualityRuleOid('ruleless'));
    }

    public function test_equality_rule_oid_stops_on_a_supertype_cycle(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.14',
            names: ['loopA'],
            superTypeOid: '1.2.3.15',
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.15',
            names: ['loopB'],
            superTypeOid: '1.2.3.14',
        ));

        self::assertNull($this->subject->getEqualityRuleOid('loopA'));
    }

    public function test_ordering_rule_oid_is_taken_from_the_supertype_when_the_type_declares_none(): void
    {
        $this->seedSupertypeChain();

        self::assertSame(
            MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            $this->subject->getOrderingRuleOid('subordinate'),
        );
    }

    public function test_the_oid_of_a_rule_is_given_when_the_type_names_it(): void
    {
        $rules = [
            MatchingRuleOid::OID_CASE_IGNORE_MATCH => MatchingRuleOid::NAME_CASE_IGNORE_MATCH,
            MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH => MatchingRuleOid::NAME_CASE_IGNORE_ORDERING_MATCH,
            MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH => MatchingRuleOid::NAME_CASE_IGNORE_SUBSTRINGS_MATCH,
        ];
        foreach ($rules as $oid => $name) {
            $this->subject->addMatchingRule(new MatchingRule(
                oid: $oid,
                names: [$name],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                comparator: new CaseIgnoreComparator(),
            ));
        }
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.18',
            names: ['namedRules'],
            equalityOid: MatchingRuleOid::NAME_CASE_IGNORE_MATCH,
            orderingOid: 'CASEIGNOREORDERINGMATCH',
            substringOid: MatchingRuleOid::NAME_CASE_IGNORE_SUBSTRINGS_MATCH,
        ));

        self::assertSame(
            array_keys($rules),
            [
                $this->subject->getEqualityRuleOid('namedRules'),
                $this->subject->getOrderingRuleOid('namedRules'),
                $this->subject->getSubstringRuleOid('namedRules'),
            ],
        );
    }

    public function test_syntax_oid_is_taken_from_the_supertype_when_the_type_declares_none(): void
    {
        $this->seedSupertypeChain();

        self::assertSame(
            SyntaxOid::OID_DIRECTORY_STRING,
            $this->subject->getSyntaxOid('subordinate'),
        );
    }

    #[DataProvider('binarySyntaxProvider')]
    public function test_it_answers_whether_a_type_holds_binary_data(
        string $type,
        bool $isBinary,
    ): void {
        $this->subject
            ->addAttributeType(new AttributeType(
                oid: '1.2.3.30',
                names: ['photo'],
                syntaxOid: SyntaxOid::OID_JPEG,
            ))
            ->addAttributeType(new AttributeType(
                oid: '1.2.3.31',
                names: ['childPhoto'],
                superTypeOid: '1.2.3.30',
            ))
            ->addAttributeType(new AttributeType(
                oid: '1.2.3.32',
                names: ['certificate'],
                syntaxOid: SyntaxOid::OID_CERTIFICATE,
            ))
            ->addAttributeType(new AttributeType(
                oid: '1.2.3.33',
                names: ['fax'],
                syntaxOid: SyntaxOid::OID_FACSIMILE_TELEPHONE_NUMBER,
            ))
            ->addAttributeType(new AttributeType(
                oid: '1.2.3.34',
                names: ['custom'],
                syntaxOid: '1.2.3.999',
            ));

        self::assertSame(
            $isBinary,
            $this->subject->hasBinarySyntax($type),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function binarySyntaxProvider(): iterable
    {
        yield 'a binary syntax of its own' => [
            'photo',
            true,
        ];
        yield 'a binary syntax inherited from its supertype' => [
            'childPhoto',
            true,
        ];
        yield 'a certificate syntax' => [
            'certificate',
            true,
        ];
        yield 'a text syntax' => [
            'fax',
            false,
        ];
        yield 'a syntax the server does not know' => [
            'custom',
            false,
        ];
        yield 'a type the schema does not define' => [
            'shoeSize',
            false,
        ];
    }

    public function test_is_integer_ordered_uses_an_ordering_rule_inherited_from_the_supertype(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.16',
            names: ['numericSuper'],
            orderingOid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.17',
            names: ['numericSub'],
            superTypeOid: '1.2.3.16',
        ));

        self::assertTrue($this->subject->isIntegerOrdered('numericSub'));
    }

    public function test_is_case_insensitive_matched_uses_an_equality_rule_inherited_from_the_supertype(): void
    {
        $this->seedSupertypeChain();

        self::assertFalse($this->subject->isCaseInsensitiveMatched('subordinate'));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function descriptionSubtypeProvider(): iterable
    {
        yield 'the same description' => [
            'cn',
            'cn',
            true,
        ];
        yield 'an alternate name of the same type' => [
            'cn',
            'commonName',
            true,
        ];
        yield 'the type by its oid' => [
            'cn',
            '2.5.4.3',
            true,
        ];
        yield 'a subtype of the wanted type' => [
            'cn',
            'name',
            true,
        ];
        yield 'a supertype of the wanted type' => [
            'name',
            'cn',
            false,
        ];
        yield 'an unrelated type' => [
            'sn',
            'cn',
            false,
        ];

        // RFC 4512 2.5.2.1: options are a set, and a subtype carries every option its supertype does.
        yield 'the same option set' => [
            'cn;lang-de',
            'cn;lang-de',
            true,
        ];
        yield 'an option set spelled in another order' => [
            'cn;lang-de;lang-en',
            'cn;lang-en;lang-de',
            true,
        ];
        yield 'options differing only by case' => [
            'cn;LANG-DE',
            'cn;lang-de',
            true,
        ];
        yield 'a superset of the wanted options' => [
            'cn;lang-de;lang-en',
            'cn;lang-de',
            true,
        ];
        yield 'every option dropped' => [
            'cn;lang-de;lang-en',
            'cn',
            true,
        ];
        yield 'a subset of the wanted options' => [
            'cn;lang-de',
            'cn;lang-de;lang-en',
            false,
        ];
        yield 'an untagged description against a tagged one' => [
            'cn',
            'cn;lang-de',
            false,
        ];
        yield 'a disjoint option' => [
            'cn;lang-de',
            'cn;lang-fr',
            false,
        ];

        // The type and the options must both hold, so a supertype request reaches a tagged subtype.
        yield 'a tagged subtype against its bare supertype' => [
            'cn;lang-de',
            'name',
            true,
        ];
        yield 'a tagged subtype against its tagged supertype' => [
            'cn;lang-de',
            'name;lang-de',
            true,
        ];
        yield 'a tagged subtype missing the supertype option' => [
            'cn;lang-de',
            'name;lang-fr',
            false,
        ];

        yield 'a type the schema does not define' => [
            'shoeSize',
            'cn',
            false,
        ];
        yield 'against a type the schema does not define' => [
            'cn',
            'shoeSize',
            false,
        ];
    }

    #[DataProvider('descriptionSubtypeProvider')]
    public function test_description_subtyping(
        string $description,
        string $ofDescription,
        bool $expected,
    ): void {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.41',
            names: ['name'],
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.3',
            names: ['cn', 'commonName'],
            superTypeOid: '2.5.4.41',
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.4',
            names: ['sn'],
            superTypeOid: '2.5.4.41',
        ));

        self::assertSame(
            $expected,
            $this->subject->isDescriptionSubtypeOf(
                $description,
                $ofDescription,
            ),
        );
    }

    public function test_a_subtype_answer_follows_a_type_redefined_after_it_was_asked(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.41',
            names: ['name'],
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
        ));

        self::assertFalse($this->subject->isDescriptionSubtypeOf(
            'cn',
            'name',
        ));

        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            superTypeOid: '2.5.4.41',
        ));

        self::assertTrue($this->subject->isDescriptionSubtypeOf(
            'cn',
            'name',
        ));
    }

    public function test_a_remembered_subtype_answer_is_never_given_to_a_different_pair(): void
    {
        $this->subject->addAttributeType($this->cn);
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.4',
            names: ['sn'],
        ));

        self::assertTrue($this->subject->isDescriptionSubtypeOf(
            "sn;p\0cn;q",
            'sn',
        ));
        self::assertFalse($this->subject->isDescriptionSubtypeOf(
            'sn;p',
            "cn;q\0sn",
        ));
    }

    public function test_an_operational_type_is_recognized_however_its_description_is_spelled(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.3.6.1.1.16.4',
            names: ['entryUUID'],
            usage: AttributeUsage::DirectoryOperation,
        ));
        $this->subject->addAttributeType($this->cn);

        foreach (['entryUUID', 'ENTRYUUID', 'entryUUID;x-tag', '1.3.6.1.1.16.4'] as $description) {
            self::assertTrue(
                $this->subject->isOperational($description),
                $description,
            );
        }
        self::assertFalse($this->subject->isOperational('cn'));
        self::assertFalse($this->subject->isOperational('unknownType'));
    }

    public function test_a_type_redefined_as_operational_is_recognized_once_it_is_added(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.4',
            names: ['tracked'],
        ));

        self::assertFalse($this->subject->isOperational('tracked'));

        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.4',
            names: ['tracked'],
            usage: AttributeUsage::DsaOperation,
        ));

        self::assertTrue($this->subject->isOperational('tracked'));
    }

    public function test_a_confidential_type_is_still_recognized_after_more_descriptions_than_are_remembered(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        self::assertTrue($this->subject->isConfidential('userPassword'));

        for ($i = 0; $i < 1100; $i++) {
            self::assertFalse($this->subject->isConfidential("unknownType{$i}"));
        }

        self::assertTrue($this->subject->isConfidential('userPassword'));
    }

    public function test_an_operational_type_is_still_recognized_after_more_descriptions_than_are_remembered(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.3.6.1.1.16.4',
            names: ['entryUUID'],
            usage: AttributeUsage::DirectoryOperation,
        ));

        self::assertTrue($this->subject->isOperational('entryUUID'));

        for ($i = 0; $i < 1100; $i++) {
            self::assertFalse($this->subject->isOperational("unknownType{$i}"));
        }

        self::assertTrue($this->subject->isOperational('entryUUID'));
    }

    public function test_a_subtype_answer_stays_right_after_more_descriptions_than_are_remembered(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.41',
            names: ['name'],
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            superTypeOid: '2.5.4.41',
        ));

        self::assertTrue($this->subject->isDescriptionSubtypeOf(
            'cn',
            'name',
        ));

        for ($i = 0; $i < 200; $i++) {
            self::assertTrue($this->subject->isDescriptionSubtypeOf(
                "cn;x-stored-{$i}",
                'name',
            ));
            self::assertFalse($this->subject->isDescriptionSubtypeOf(
                'cn',
                "name;x-asked-{$i}",
            ));
        }

        self::assertTrue($this->subject->isDescriptionSubtypeOf(
            'cn',
            'name',
        ));
    }

    public function test_the_names_a_type_covers_are_every_spelling_of_it_and_of_its_subtypes(): void
    {
        $this->seedSupertypeChain();
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['unrelated'],
        ));

        self::assertEqualsCanonicalizing(
            ['supertype', '1.2.3.10', 'intermediate', '1.2.3.20', 'subordinate', '1.2.3.21'],
            array_keys($this->subject->typeAndSubtypeNames('Supertype')),
        );
    }

    public function test_the_names_a_type_covers_exclude_its_supertypes(): void
    {
        $this->seedSupertypeChain();

        self::assertEqualsCanonicalizing(
            ['intermediate', '1.2.3.20', 'subordinate', '1.2.3.21'],
            array_keys($this->subject->typeAndSubtypeNames('1.2.3.20')),
        );
    }

    public function test_the_names_a_type_covers_include_every_name_it_is_known_by(): void
    {
        $this->subject->addAttributeType($this->cn);

        self::assertEqualsCanonicalizing(
            ['cn', 'commonname', '2.5.4.3'],
            array_keys($this->subject->typeAndSubtypeNames('commonName')),
        );
    }

    public function test_an_undefined_type_covers_only_its_own_name(): void
    {
        self::assertSame(
            ['unknowntype' => true],
            $this->subject->typeAndSubtypeNames('unknownType'),
        );
    }

    public function test_the_names_a_type_covers_follow_a_subtype_added_after_they_were_asked(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.41',
            names: ['name'],
        ));

        self::assertArrayNotHasKey(
            'cn',
            $this->subject->typeAndSubtypeNames('name'),
        );

        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.3',
            names: ['cn'],
            superTypeOid: '2.5.4.41',
        ));

        self::assertArrayHasKey(
            'cn',
            $this->subject->typeAndSubtypeNames('name'),
        );
    }

    public function test_the_names_a_type_covers_stay_right_after_more_types_than_are_remembered(): void
    {
        $this->subject->addAttributeType($this->cn);

        for ($i = 0; $i < 1100; $i++) {
            $this->subject->typeAndSubtypeNames("unknownType{$i}");
        }

        self::assertArrayHasKey(
            '2.5.4.3',
            $this->subject->typeAndSubtypeNames('cn'),
        );
    }

    public function test_a_description_longer_than_any_type_name_is_still_answered(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '2.5.4.35',
            names: ['userPassword'],
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $description = 'userPassword;x-' . str_repeat(
            'o',
            Attribute::MAX_DESCRIPTION_LENGTH,
        );

        self::assertTrue($this->subject->isConfidential($description));
        self::assertTrue($this->subject->isDescriptionSubtypeOf(
            $description,
            'userPassword',
        ));
        self::assertFalse($this->subject->isDescriptionSubtypeOf(
            'userPassword',
            $description,
        ));
    }

    public function test_a_merged_schema_resolves_object_identifiers_against_its_own_definitions(): void
    {
        $this->subject->addMatchingRule(new MatchingRule(
            oid: MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH,
            names: [MatchingRuleOid::NAME_OBJECT_IDENTIFIER_MATCH],
            syntaxOid: SyntaxOid::OID_OID,
            comparator: new CaseIgnoreComparator(),
        ));
        $this->subject->getComparator(MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH);

        $merged = $this->subject->merge((new Schema())->addObjectClass($this->person));

        self::assertTrue($merged->getComparator(MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH)?->equals(
            'person',
            '2.5.6.6',
        ));
    }

    public function test_a_merged_schema_answers_from_its_own_types_after_its_source_changes(): void
    {
        $merged = $this->subject->merge((new Schema())->addObjectClass($this->person));

        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.4',
            names: ['secretTracked'],
            usage: AttributeUsage::DsaOperation,
            extensions: [AttributeType::EXTENSION_CONFIDENTIAL => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));

        self::assertFalse($merged->isConfidential('secretTracked'));
        self::assertFalse($merged->isOperational('secretTracked'));
        self::assertTrue($this->subject->isConfidential('secretTracked'));
        self::assertTrue($this->subject->isOperational('secretTracked'));
    }

    public function test_a_standard_ordering_rule_is_an_ordering_rule_when_no_type_names_it(): void
    {
        $this->subject->addMatchingRule(new MatchingRule(
            oid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            names: [MatchingRuleOid::NAME_INTEGER_ORDERING_MATCH],
            syntaxOid: SyntaxOid::OID_INTEGER,
            comparator: new CaseIgnoreComparator(),
        ));

        self::assertTrue($this->subject->isOrderingRule(MatchingRuleOid::NAME_INTEGER_ORDERING_MATCH));
    }

    public function test_a_custom_rule_named_as_an_ordering_by_oid_is_an_ordering_rule(): void
    {
        $this->subject->addMatchingRule($this->customOrderingRule());
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['ordered'],
            orderingOid: '1.2.3.99',
        ));

        self::assertTrue($this->subject->isOrderingRule('customOrderingMatch'));
    }

    public function test_a_custom_rule_named_as_an_ordering_by_descriptor_is_an_ordering_rule(): void
    {
        $this->subject->addMatchingRule($this->customOrderingRule());
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['ordered'],
            orderingOid: 'customOrderingMatch',
        ));

        self::assertTrue($this->subject->isOrderingRule('1.2.3.99'));
    }

    public function test_a_rule_no_type_names_as_an_ordering_is_not_an_ordering_rule(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['compared'],
            equalityOid: '2.5.13.2',
        ));

        self::assertFalse($this->subject->isOrderingRule('caseIgnoreMatch'));
    }

    public function test_an_unknown_rule_is_not_an_ordering_rule(): void
    {
        self::assertFalse($this->subject->isOrderingRule('1.2.3.4.5'));
    }

    public function test_a_type_added_after_an_ordering_lookup_is_seen_by_the_next_lookup(): void
    {
        $this->subject->addMatchingRule($this->customOrderingRule());
        self::assertFalse($this->subject->isOrderingRule('1.2.3.99'));

        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['ordered'],
            orderingOid: '1.2.3.99',
        ));

        self::assertTrue($this->subject->isOrderingRule('1.2.3.99'));
    }

    public function test_a_rule_asserting_a_substring_assertion_is_a_substring_rule(): void
    {
        $this->subject->addMatchingRule(new MatchingRule(
            oid: '2.5.13.4',
            names: ['caseIgnoreSubstringsMatch'],
            syntaxOid: SyntaxOid::OID_SUBSTRING_ASSERTION,
            comparator: new CaseIgnoreComparator(),
        ));

        self::assertTrue($this->subject->isSubstringRule('caseIgnoreSubstringsMatch'));
    }

    public function test_a_rule_asserting_a_whole_value_is_not_a_substring_rule(): void
    {
        $this->subject->addMatchingRule($this->caseIgnore);

        self::assertFalse($this->subject->isSubstringRule('2.5.13.2'));
    }

    public function test_has_subtypes_recognizes_a_supertype_named_by_descriptor(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.30',
            names: ['customName'],
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.31',
            names: ['customAlias'],
            superTypeOid: 'customName',
        ));

        self::assertTrue($this->subject->hasSubtypes('customName'));
        self::assertSame(
            [
                'customname',
                'customalias',
            ],
            $this->subject->typeAndSubtypePrimaryNames('customName'),
        );
    }

    public function test_subtype_primary_names_resets_when_a_subtype_is_added(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.40',
            names: ['leafType'],
        ));

        self::assertSame(
            [],
            $this->subject->typeAndSubtypePrimaryNames('leafType'),
        );

        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.41',
            names: ['childType'],
            superTypeOid: 'leafType',
        ));

        self::assertSame(
            [
                'leaftype',
                'childtype',
            ],
            $this->subject->typeAndSubtypePrimaryNames('leafType'),
        );
    }

    private function customOrderingRule(): MatchingRule
    {
        return new MatchingRule(
            oid: '1.2.3.99',
            names: ['customOrderingMatch'],
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            comparator: new CaseIgnoreComparator(),
        );
    }

    /**
     * A supertype declaring every rule, an intermediate declaring none, and a subtype declaring none.
     */
    private function seedSupertypeChain(): void
    {
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.10',
            names: ['supertype'],
            equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
            orderingOid: MatchingRuleOid::OID_CASE_IGNORE_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.20',
            names: ['intermediate'],
            superTypeOid: '1.2.3.10',
        ));
        $this->subject->addAttributeType(new AttributeType(
            oid: '1.2.3.21',
            names: ['subordinate'],
            superTypeOid: '1.2.3.20',
        ));
    }
}
