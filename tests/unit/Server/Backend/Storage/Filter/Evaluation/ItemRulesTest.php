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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\BitMaskComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\ItemRules;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ItemRulesTest extends TestCase
{
    use ServerContainerTrait;

    private ItemRules $subject;

    private ItemRules $withoutRules;

    protected function setUp(): void
    {
        $schema = $this->fromContainer(ServerOptions::class)->getSchema();
        $emptySchema = new Schema();

        $this->subject = new ItemRules(
            $schema,
            new EqualityComparatorResolver($schema),
            new CaseIgnoreComparator(),
            new CaseExactComparator(),
            new IntegerComparator(),
            new BitMaskComparator(requireAllBits: true),
            new BitMaskComparator(requireAllBits: false),
        );
        $this->withoutRules = new ItemRules(
            $emptySchema,
            new EqualityComparatorResolver($emptySchema),
            new CaseIgnoreComparator(),
            new CaseExactComparator(),
            new IntegerComparator(),
            new BitMaskComparator(requireAllBits: true),
            new BitMaskComparator(requireAllBits: false),
        );
    }

    public function test_a_rule_the_schema_defines_matches_through_its_comparator(): void
    {
        $rule = $this->subject->extensibleRule(
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            'cn',
        );

        self::assertNotNull($rule);
        self::assertTrue($rule->prepare('alice smith')->matches('Alice  Smith'));
    }

    public function test_an_ordering_rule_matches_a_value_less_than_the_assertion(): void
    {
        $rule = $this->subject->extensibleRule(
            MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            'uidNumber',
        );

        self::assertNotNull($rule);
        self::assertTrue($rule->prepare('10')->matches('5'));
        self::assertFalse($rule->prepare('10')->matches('10'));
        self::assertFalse($rule->prepare('5')->matches('10'));
    }

    public function test_a_substring_rule_has_no_matcher_for_an_extensible_match(): void
    {
        self::assertNull($this->subject->extensibleRule(
            MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH,
            'cn',
        ));
    }

    public function test_an_unrecognized_rule_has_no_matcher(): void
    {
        self::assertNull($this->subject->extensibleRule(
            '1.2.3.4.5',
            'cn',
        ));
    }

    public function test_an_absent_rule_matches_by_the_equality_rule_of_the_type(): void
    {
        $rule = $this->subject->extensibleRule(
            null,
            'mail',
        );

        self::assertNotNull($rule);
        self::assertTrue($rule->prepare('alice@example.com')->matches('Alice@Example.com'));
    }

    public function test_an_absent_rule_and_type_match_without_regard_to_case(): void
    {
        $rule = $this->subject->extensibleRule(
            null,
            null,
        );

        self::assertNotNull($rule);
        self::assertTrue($rule->prepare('ALICE')->matches('Alice'));
    }

    public function test_an_ordering_rule_keeps_its_own_meaning_when_its_comparator_also_serves_an_equality_rule(): void
    {
        $equality = $this->subject->extensibleRule(
            MatchingRuleOid::OID_INTEGER_MATCH,
            'uidNumber',
        );
        $ordering = $this->subject->extensibleRule(
            MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            'uidNumber',
        );

        self::assertNotNull($equality);
        self::assertNotNull($ordering);
        self::assertTrue($equality->prepare('10')->matches('10'));
        self::assertTrue($ordering->prepare('10')->matches('5'));
        self::assertFalse($ordering->prepare('10')->matches('10'));
    }

    #[DataProvider('builtinRuleProvider')]
    public function test_a_rule_the_schema_lacks_falls_back_to_its_builtin_meaning(
        string $rule,
        string $value,
        string $assertion,
        bool $expected,
    ): void {
        $builtin = $this->withoutRules->extensibleRule(
            $rule,
            'cn',
        );

        self::assertNotNull($builtin);
        self::assertSame(
            $expected,
            $builtin->prepare($assertion)->matches($value),
        );
    }

    public static function builtinRuleProvider(): Generator
    {
        yield 'caseIgnoreMatch on a differently cased value' => [
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            'Alice',
            'alice',
            true,
        ];
        yield 'caseIgnoreMatch on another value' => [
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            'Alice',
            'Bob',
            false,
        ];
        yield 'caseIgnoreMatch on a value with insignificant spaces' => [
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            'Alice  Smith',
            'alice smith',
            true,
        ];
        yield 'caseExactMatch on the same value' => [
            MatchingRuleOid::OID_CASE_EXACT_MATCH,
            'Alice',
            'Alice',
            true,
        ];
        yield 'caseExactMatch on a differently cased value' => [
            MatchingRuleOid::OID_CASE_EXACT_MATCH,
            'Alice',
            'alice',
            false,
        ];
        yield 'caseExactMatch on a value with insignificant spaces' => [
            MatchingRuleOid::OID_CASE_EXACT_MATCH,
            'Alice  Smith',
            'Alice Smith',
            true,
        ];
        yield 'bitAnd with every asserted bit set' => [
            MatchingRuleOid::OID_BIT_AND_MATCH,
            '7',
            '3',
            true,
        ];
        yield 'bitAnd with an asserted bit missing' => [
            MatchingRuleOid::OID_BIT_AND_MATCH,
            '4',
            '3',
            false,
        ];
        yield 'bitOr with one asserted bit set' => [
            MatchingRuleOid::OID_BIT_OR_MATCH,
            '4',
            '6',
            true,
        ];
        yield 'bitOr with no asserted bit set' => [
            MatchingRuleOid::OID_BIT_OR_MATCH,
            '1',
            '6',
            false,
        ];
    }

    #[DataProvider('orderingProvider')]
    public function test_an_ordered_item_orders_by_the_rule_or_syntax_of_its_type(
        string $description,
        bool $ordersNumerically,
    ): void {
        $comparison = $this->subject->orderingComparator($description)->compare(
            '9',
            '10',
        );

        self::assertSame(
            $ordersNumerically,
            $comparison < 0,
        );
    }

    public static function orderingProvider(): Generator
    {
        yield 'an integer syntax without an ordering rule' => [
            'uidNumber',
            true,
        ];
        yield 'a string syntax without an ordering rule' => [
            'description',
            false,
        ];
        yield 'a type the schema does not define' => [
            'shoeSize',
            false,
        ];
        yield 'a description with options' => [
            'uidNumber;x-tag',
            true,
        ];
    }

    #[DataProvider('octetOrderingProvider')]
    public function test_an_ordered_item_on_a_type_with_no_ordering_rule_orders_binary_data_by_its_octets(
        string $description,
        bool $ordersByOctets,
    ): void {
        $comparison = $this->subject->orderingComparator($description)->compare(
            'B',
            'a',
        );

        self::assertSame(
            $ordersByOctets,
            $comparison < 0,
        );
    }

    public static function octetOrderingProvider(): Generator
    {
        yield 'a binary syntax' => [
            'jpegPhoto',
            true,
        ];
        yield 'a binary syntax with an equality rule' => [
            'userPassword',
            true,
        ];
        yield 'a text syntax' => [
            'description',
            false,
        ];
    }

    #[DataProvider('substringRuleProvider')]
    public function test_the_substring_rule_comes_from_the_type_or_its_supertypes(
        string $description,
        ?string $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->substringRuleOid($description),
        );
    }

    public static function substringRuleProvider(): Generator
    {
        yield 'declared by the type' => [
            'cn',
            MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH,
        ];
        yield 'declared with options on the description' => [
            'cn;lang-en',
            MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH,
        ];
        yield 'declared by no type' => [
            'uidNumber',
            null,
        ];
    }

    public function test_a_substring_item_tests_values_with_its_rule_and_every_component(): void
    {
        $rule = $this->subject->substringRule(MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH);
        $assertion = $this->subject->substringAssertion(Filters::substring(
            'cn',
            'A',
            'ce',
            'li',
        ));

        self::assertTrue($rule->substringMatches(
            'ALICE',
            $assertion,
        ));
        self::assertFalse($rule->substringMatches(
            'Alce',
            $assertion,
        ));
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidated(
            SchemaResource::Core,
            SchemaResource::Nis,
        );
    }
}
