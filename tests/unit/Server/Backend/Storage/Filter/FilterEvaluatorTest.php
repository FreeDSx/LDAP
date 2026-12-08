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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Filter;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\UndefinedCause;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Rule\InvocationOrder;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Schema\RuleUnderTestSchema;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class FilterEvaluatorTest extends TestCase
{
    use ServerContainerTrait;

    private FilterEvaluatorInterface $subject;

    private Entry $entry;

    protected function setUp(): void
    {
        // NIS is merged in for uidNumber: an unrecognized type is Undefined, so the fixture must define what it asserts on.
        $this->subject = $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: TestServerOptions::validated(
                SchemaValidationMode::Strict,
                SchemaResource::Core,
                SchemaResource::Nis,
            ),
        );

        $this->entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('sn', 'Smith'),
            new Attribute('mail', 'alice@example.com'),
            new Attribute('objectClass', 'inetOrgPerson', 'person', 'top'),
            new Attribute('uid', 'asmith'),
            new Attribute('uidNumber', '1001'),
        );
    }

    public function test_present_returns_true_when_attribute_exists(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, new PresentFilter('cn')),
        );
    }

    public function test_present_returns_false_when_attribute_missing(): void
    {
        self::assertFalse(
            $this->subject->evaluate($this->entry, new PresentFilter('telephoneNumber')),
        );
    }

    public function test_present_is_case_insensitive_for_attribute_name(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, new PresentFilter('CN')),
        );
    }

    public function test_equality_matches_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::equal('cn', 'Alice')),
        );
    }

    public function test_equality_is_case_insensitive(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::equal('cn', 'ALICE')),
        );
    }

    public function test_equality_returns_false_when_no_match(): void
    {
        self::assertFalse(
            $this->subject->evaluate($this->entry, Filters::equal('cn', 'Bob')),
        );
    }

    public function test_equality_returns_false_when_attribute_missing(): void
    {
        self::assertFalse(
            $this->subject->evaluate($this->entry, Filters::equal('telephoneNumber', '555')),
        );
    }

    public function test_equality_matches_any_value_in_multivalued_attribute(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::equal('objectClass', 'person')),
        );
    }

    public function test_substring_startswith(): void
    {
        $filter = (new SubstringFilter('cn'))->setStartsWith('Ali');
        self::assertTrue($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_endswith(): void
    {
        $filter = (new SubstringFilter('cn'))->setEndsWith('ice');
        self::assertTrue($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_contains(): void
    {
        $filter = (new SubstringFilter('mail'))->setContains('example');
        self::assertTrue($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_all_parts_must_match_same_value(): void
    {
        // startsWith from cn, endsWith from sn — can't match same value
        $filter = (new SubstringFilter('cn'))
            ->setStartsWith('Ali')
            ->setEndsWith('Smith');
        self::assertFalse($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_is_case_insensitive(): void
    {
        $filter = (new SubstringFilter('cn'))->setStartsWith('ALI');
        self::assertTrue($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_returns_false_when_no_match(): void
    {
        $filter = (new SubstringFilter('cn'))->setStartsWith('Bob');
        self::assertFalse($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_any_does_not_match_within_initial_portion(): void
    {
        // RFC 4511 §4.5.1.7.1: 'any' must appear AFTER the initial match.
        // "testing" starts with "test" (positions 0-3); the 'any' "t" must be
        // found at position 4+. "ing" has no "t", so the filter must not match.
        $entry = new Entry(
            new Dn('cn=testing,dc=example,dc=com'),
            new Attribute('cn', 'testing'),
        );
        $filter = (new SubstringFilter('cn'))
            ->setStartsWith('test')
            ->setContains('t');

        self::assertFalse($this->subject->evaluate($entry, $filter));
    }

    public function test_substring_any_matches_after_initial_portion(): void
    {
        // "testting" has a second "t" at position 4, which is after the "test" initial.
        $entry = new Entry(
            new Dn('cn=testting,dc=example,dc=com'),
            new Attribute('cn', 'testting'),
        );
        $filter = (new SubstringFilter('cn'))
            ->setStartsWith('test')
            ->setContains('t');

        self::assertTrue($this->subject->evaluate($entry, $filter));
    }

    public function test_substring_final_requires_distinct_occurrence_from_any(): void
    {
        // RFC 4511 §4.5.1.7.1: 'final' must start after the last 'any' match.
        // Filter *foo*foo against value "foo": the 'any' match consumes "foo" at [0,2],
        // leaving nothing for 'final' to start at position >= 3 — no match.
        $entry = new Entry(
            new Dn('cn=foo,dc=example,dc=com'),
            new Attribute('cn', 'foo'),
        );
        $filter = (new SubstringFilter('cn'))
            ->setContains('foo')
            ->setEndsWith('foo');

        self::assertFalse($this->subject->evaluate($entry, $filter));
    }

    public function test_substring_final_matches_after_any_when_two_occurrences_exist(): void
    {
        // "foofoo" has two non-overlapping occurrences: 'any' at [0,2], 'final' at [3,5].
        $entry = new Entry(
            new Dn('cn=foofoo,dc=example,dc=com'),
            new Attribute('cn', 'foofoo'),
        );
        $filter = (new SubstringFilter('cn'))
            ->setContains('foo')
            ->setEndsWith('foo');

        self::assertTrue($this->subject->evaluate($entry, $filter));
    }

    public function test_substring_ordered_contains(): void
    {
        $filter = (new SubstringFilter('mail'))
            ->setContains('alice', 'example');
        self::assertTrue($this->subject->evaluate($this->entry, $filter));
    }

    public function test_substring_ordered_contains_rejects_wrong_order(): void
    {
        $filter = (new SubstringFilter('mail'))
            ->setContains('example', 'alice');
        self::assertFalse($this->subject->evaluate($this->entry, $filter));
    }

    public function test_gte_matches_equal_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::greaterThanOrEqual('uidNumber', '1001')),
        );
    }

    public function test_gte_matches_greater_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::greaterThanOrEqual('uidNumber', '1000')),
        );
    }

    public function test_gte_returns_false_when_less(): void
    {
        self::assertFalse(
            $this->subject->evaluate($this->entry, Filters::greaterThanOrEqual('uidNumber', '2000')),
        );
    }

    public function test_lte_matches_equal_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::lessThanOrEqual('uidNumber', '1001')),
        );
    }

    public function test_lte_matches_lesser_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, Filters::lessThanOrEqual('uidNumber', '9999')),
        );
    }

    public function test_lte_returns_false_when_greater(): void
    {
        self::assertFalse(
            $this->subject->evaluate($this->entry, Filters::lessThanOrEqual('uidNumber', '500')),
        );
    }

    /**
     * Ordering follows the schema, so a type with no ORDERING rule and a non-integer syntax orders as a string.
     */
    public function test_gte_orders_as_a_string_when_the_type_has_no_ordering_rule(): void
    {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('description', '10'),
        );

        self::assertFalse(
            $this->subject->evaluate($entry, Filters::greaterThanOrEqual('description', '5')),
        );
    }

    public function test_gte_preserves_leading_zeros_as_strings(): void
    {
        // '007' has a leading zero, so ctype_digit still returns true but the value
        // integer-compares as 7, which is less than 10 — gte('10') must be false.
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('employeeId', '007'),
        );

        self::assertFalse(
            $this->subject->evaluate(
                $entry,
                Filters::greaterThanOrEqual('employeeId', '10'),
            ),
        );
    }

    public function test_approximate_matches_equal_value(): void
    {
        self::assertTrue(
            $this->subject->evaluate($this->entry, new ApproximateFilter('cn', 'Alice')),
        );
    }

    public function test_approximate_is_case_insensitive(): void
    {
        self::assertTrue(
            $this->subject->evaluate(
                $this->entry,
                new ApproximateFilter('cn', 'ALICE'),
            ),
        );
    }

    #[DataProvider('unknownDescriptorFilterProvider')]
    public function test_a_negated_item_naming_an_unknown_descriptor_stays_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::not($filter),
        ));
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function unknownDescriptorFilterProvider(): iterable
    {
        yield 'equality' => [
            Filters::equal(
                'objectClass',
                'bogusClass',
            ),
        ];
        yield 'approximate' => [
            Filters::approximate(
                'objectClass',
                'bogusClass',
            ),
        ];
    }

    public function test_and_returns_true_when_all_match(): void
    {
        $filter = Filters::and(
            Filters::equal('cn', 'Alice'),
            Filters::equal('sn', 'Smith'),
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_and_returns_false_when_one_does_not_match(): void
    {
        $filter = Filters::and(
            Filters::equal('cn', 'Alice'),
            Filters::equal('sn', 'Jones'),
        );

        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_or_returns_true_when_one_matches(): void
    {
        $filter = Filters::or(
            Filters::equal('cn', 'Bob'),
            Filters::equal('cn', 'Alice'),
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_or_returns_false_when_none_match(): void
    {
        $filter = Filters::or(
            Filters::equal('cn', 'Bob'),
            Filters::equal('cn', 'Charlie'),
        );
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_rfc_4526_empty_and_filter_evaluates_to_true(): void
    {
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            Filters::and(),
        ));
    }

    public function test_rfc_4526_empty_or_filter_evaluates_to_false(): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::or(),
        ));
    }

    public function test_not_negates_match(): void
    {
        $filter = Filters::not(Filters::equal('cn', 'Alice'));
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_not_negates_non_match(): void
    {
        $filter = Filters::not(Filters::equal('cn', 'Bob'));
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_nested_and_or(): void
    {
        $filter = Filters::and(
            Filters::equal('objectClass', 'inetOrgPerson'),
            Filters::or(
                Filters::equal('cn', 'Bob'),
                Filters::equal('sn', 'Smith'),
            ),
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_default_case_ignore(): void
    {
        $filter = new MatchingRuleFilter(
            null,
            'cn',
            'ALICE',
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_case_exact_match(): void
    {
        $filter = new MatchingRuleFilter(
            '2.5.13.5',
            'cn',
            'Alice',
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_case_exact_no_match(): void
    {
        $filter = new MatchingRuleFilter(
            '2.5.13.5',
            'cn',
            'ALICE',
        );
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_bit_and(): void
    {
        // uidNumber = 1001 = 0b1111101001
        // filter value = 8 = 0b0000001000 (bit 3 set)
        // 1001 & 8 = 8 => true
        $filter = new MatchingRuleFilter(
            '1.2.840.113556.1.4.803',
            'uidNumber',
            '8',
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_bit_and_no_match(): void
    {
        // 1001 & 2 = 0 => false
        $filter = new MatchingRuleFilter(
            '1.2.840.113556.1.4.803',
            'uidNumber',
            '2',
        );
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_unknown_is_undefined_rather_than_an_error(): void
    {
        // RFC 4511 4.5.1.7: "Servers MUST NOT return errors if ... matching rule ids are not recognized".
        self::assertFalse(
            $this->subject->evaluate(
                $this->entry,
                new MatchingRuleFilter('1.2.3.4.5.unknown', 'cn', 'Alice'),
            ),
        );
    }

    #[DataProvider('orderingRuleProvider')]
    public function test_an_ordering_rule_matches_a_value_less_than_the_assertion(
        string $rule,
        string $attribute,
        string $value,
        string $assertion,
        bool $expected,
    ): void {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute($attribute, $value),
        );

        self::assertSame(
            $expected,
            $this->subject->evaluate(
                $entry,
                new MatchingRuleFilter(
                    $rule,
                    $attribute,
                    $assertion,
                ),
            ),
        );
    }

    /**
     * @return Generator<string, array{rule: string, attribute: string, value: string, assertion: string, expected: bool}>
     */
    public static function orderingRuleProvider(): Generator
    {
        yield 'integer less than' => [
            'rule' => '2.5.13.15',
            'attribute' => 'uidNumber',
            'value' => '5',
            'assertion' => '10',
            'expected' => true,
        ];

        yield 'integer equal' => [
            'rule' => '2.5.13.15',
            'attribute' => 'uidNumber',
            'value' => '10',
            'assertion' => '10',
            'expected' => false,
        ];

        yield 'integer greater than' => [
            'rule' => '2.5.13.15',
            'attribute' => 'uidNumber',
            'value' => '20',
            'assertion' => '10',
            'expected' => false,
        ];

        yield 'integer by name' => [
            'rule' => 'integerOrderingMatch',
            'attribute' => 'uidNumber',
            'value' => '5',
            'assertion' => '10',
            'expected' => true,
        ];

        yield 'case ignore less than' => [
            'rule' => 'caseIgnoreOrderingMatch',
            'attribute' => 'cn',
            'value' => 'alice',
            'assertion' => 'BOB',
            'expected' => true,
        ];

        yield 'case ignore greater than' => [
            'rule' => 'caseIgnoreOrderingMatch',
            'attribute' => 'cn',
            'value' => 'carol',
            'assertion' => 'BOB',
            'expected' => false,
        ];
    }

    #[DataProvider('substringRuleProvider')]
    public function test_a_substring_rule_is_undefined_in_both_polarities(
        string $rule,
        string $attribute,
        string $assertion,
    ): void {
        $filter = new MatchingRuleFilter(
            $rule,
            $attribute,
            $assertion,
        );

        self::assertSame(
            [false, false],
            [
                $this->subject->evaluate($this->entry, $filter),
                $this->subject->evaluate($this->entry, Filters::not($filter)),
            ],
        );
    }

    /**
     * @return Generator<string, array{rule: string, attribute: string, assertion: string}>
     */
    public static function substringRuleProvider(): Generator
    {
        yield 'caseIgnoreSubstringsMatch by oid, a whole value' => [
            'rule' => '2.5.13.4',
            'attribute' => 'cn',
            'assertion' => 'Alice',
        ];

        yield 'caseIgnoreSubstringsMatch by name, a pattern' => [
            'rule' => 'caseIgnoreSubstringsMatch',
            'attribute' => 'cn',
            'assertion' => 'Al*',
        ];

        yield 'caseExactSubstringsMatch' => [
            'rule' => 'caseExactSubstringsMatch',
            'attribute' => 'cn',
            'assertion' => '*lic*',
        ];

        yield 'caseIgnoreIA5SubstringsMatch' => [
            'rule' => 'caseIgnoreIA5SubstringsMatch',
            'attribute' => 'mail',
            'assertion' => '*@example.com',
        ];
    }

    public function test_matching_rule_dn_attributes(): void
    {
        $filter = new MatchingRuleFilter(
            null,
            'cn',
            'alice',
            true,
        );
        // The DN is cn=Alice,dc=example,dc=com — 'alice' matches the RDN value
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_dn_attributes_includes_multivalued_rdn_components(): void
    {
        $entry = new Entry(
            new Dn('cn=John+uid=jdoe,dc=example,dc=com'),
            new Attribute('cn', 'John'),
        );

        $filter = new MatchingRuleFilter(
            null,
            'uid',
            'jdoe',
            true,
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            $filter,
        ));
    }

    public function test_matching_rule_dn_attributes_filters_by_attribute_name(): void
    {
        // Filter targets 'uid', DN has dc=example — must NOT match "example" via the dc component.
        $filter = new MatchingRuleFilter(
            null,
            'uid',
            'example',
            true,
        );

        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_dn_attributes_without_attribute_name_matches_any_component(): void
    {
        // No attribute name set + dnAttributes — should match any RDN component value.
        $filter = new MatchingRuleFilter(
            null,
            null,
            'example',
            true,
        );

        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_matching_rule_null_attribute_matches_all(): void
    {
        // No attribute name set — should match against all attribute values
        $filter = new MatchingRuleFilter(
            null,
            null,
            'Smith',
        );
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_not_returns_true_when_a_recognizable_attribute_is_absent(): void
    {
        // Undefined is for what the server cannot determine (RFC 4511 4.5.1.7); an absent value is simply false,
        // exactly as it already is for a present filter on the same attribute.
        self::assertTrue(
            $this->subject->evaluate(
                $this->entry,
                Filters::not(Filters::equal('description', 'test')),
            ),
        );
    }

    public function test_not_present_on_absent_attribute_returns_true(): void
    {
        // PresentFilter is definitively FALSE (not UNDEFINED) when absent.
        // NOT(FALSE) = TRUE, so (!(description=*)) matches.
        self::assertTrue(
            $this->subject->evaluate(
                $this->entry,
                Filters::not(new PresentFilter('description')),
            ),
        );
    }

    public function test_and_with_undefined_child_returns_false(): void
    {
        // AND(TRUE, UNDEFINED) = UNDEFINED → false at the public boundary.
        $filter = Filters::and(
            Filters::equal('cn', 'Alice'),
            Filters::equal('description', 'test'),
        );

        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_or_with_undefined_child_returns_false(): void
    {
        // OR(FALSE, UNDEFINED) = UNDEFINED → false at the public boundary.
        $filter = Filters::or(
            Filters::equal('cn', 'Bob'),
            Filters::equal('description', 'test'),
        );

        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_or_with_true_and_undefined_returns_true(): void
    {
        // OR(TRUE, UNDEFINED) = TRUE — short-circuits on the first TRUE.
        $filter = Filters::or(
            Filters::equal('cn', 'Alice'),
            Filters::equal('description', 'test'),
        );

        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_and_with_false_and_undefined_returns_false(): void
    {
        // AND(FALSE, UNDEFINED) = FALSE — short-circuits on the first FALSE.
        $filter = Filters::and(
            Filters::equal('cn', 'Bob'),
            Filters::equal('description', 'test'),
        );

        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_unknown_filter_type_throws_protocol_error(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject->evaluate(
            $this->entry,
            $this->createMock(FilterInterface::class),
        );
    }

    public function test_equality_matches_attribute_with_mixed_case_name_on_entry(): void
    {
        $entry = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('CN', 'Bob'),
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            Filters::equal('cn', 'Bob'),
        ));
    }

    public function test_equality_with_attribute_options_in_filter_matches_same_options_on_entry(): void
    {
        $entry = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn;lang-en', 'Hello'),
            new Attribute('cn;lang-de', 'Hallo'),
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            Filters::equal('cn;lang-en', 'Hello'),
        ));
        self::assertFalse($this->subject->evaluate(
            $entry,
            Filters::equal('cn;lang-en', 'Hallo'),
        ));
    }

    public function test_equality_with_attribute_options_in_filter_does_not_match_base_only_entry(): void
    {
        $entry = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Hello'),
        );

        self::assertFalse($this->subject->evaluate(
            $entry,
            Filters::equal('cn;lang-en', 'Hello'),
        ));
    }

    public function test_equality_filter_without_options_matches_any_option_variant_on_entry(): void
    {
        $entry = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn;lang-en', 'Hello'),
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            Filters::equal('cn', 'Hello'),
        ));
    }

    public function test_equality_multi_valued_attribute_matches_second_value(): void
    {
        $entry = new Entry(
            new Dn('cn=Multi,dc=example,dc=com'),
            new Attribute('mail', 'a@foo.bar', 'b@foo.bar', 'c@foo.bar'),
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            Filters::equal('mail', 'b@foo.bar'),
        ));
    }

    public function test_substring_present_absent_and_options_conformance(): void
    {
        $entry = new Entry(
            new Dn('cn=Ann,dc=example,dc=com'),
            new Attribute('cn;lang-en', 'Annabelle'),
        );

        $filter = (new SubstringFilter('cn'))->setStartsWith('Ann');
        self::assertTrue($this->subject->evaluate($entry, $filter));

        $filterMiss = (new SubstringFilter('sn'))->setStartsWith('Ann');
        self::assertFalse($this->subject->evaluate($entry, $filterMiss));
    }

    public function test_gte_undefined_when_attribute_absent(): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::greaterThanOrEqual('employeeNumber', '1'),
        ));
    }

    public function test_lte_undefined_when_attribute_absent(): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::lessThanOrEqual('employeeNumber', '1'),
        ));
    }

    public function test_approximate_undefined_when_attribute_absent(): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            new ApproximateFilter('employeeNumber', '1'),
        ));
    }

    public function test_same_filter_against_many_entries_produces_consistent_results(): void
    {
        $filter = Filters::equal('cn', 'Alice');

        $matching = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );
        $nonMatching = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        );

        for ($i = 0; $i < 50; $i++) {
            self::assertTrue($this->subject->evaluate($matching, $filter));
            self::assertFalse($this->subject->evaluate($nonMatching, $filter));
        }
    }

    public function test_same_substring_filter_against_many_entries_is_stable(): void
    {
        $filter = (new SubstringFilter('mail'))
            ->setStartsWith('alice')
            ->setContains('example')
            ->setEndsWith('com');

        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('mail', 'alice@example.com'),
        );

        for ($i = 0; $i < 25; $i++) {
            self::assertTrue($this->subject->evaluate($entry, $filter));
        }
    }

    public function test_same_gte_filter_against_digit_and_non_digit_entries_is_stable(): void
    {
        $filter = Filters::greaterThanOrEqual('uidNumber', '100');

        $digitMatches = new Entry(
            new Dn('cn=One,dc=example,dc=com'),
            new Attribute('uidNumber', '500'),
        );
        $digitMisses = new Entry(
            new Dn('cn=Two,dc=example,dc=com'),
            new Attribute('uidNumber', '99'),
        );

        for ($i = 0; $i < 25; $i++) {
            self::assertTrue($this->subject->evaluate($digitMatches, $filter));
            self::assertFalse($this->subject->evaluate($digitMisses, $filter));
        }
    }

    public function test_a_reused_filter_with_options_matches_only_entries_holding_those_options(): void
    {
        $this->assertReusedFilterMatches(
            Filters::equal(
                'cn;lang-en',
                'Alice',
            ),
            [
                'cn;lang-en' => true,
                'cn;lang-en;x-extra' => true,
                'cn;lang-fr' => false,
                'cn' => false,
            ],
        );
    }

    public function test_a_reused_filter_without_options_matches_every_option_variant_and_alias_of_its_type(): void
    {
        $this->assertReusedFilterMatches(
            Filters::equal(
                'cn',
                'Alice',
            ),
            [
                'cn' => true,
                'cn;lang-en' => true,
                'commonName' => true,
                'CN' => true,
                'sn' => false,
            ],
        );
    }

    public function test_a_reused_supertype_filter_matches_the_values_of_each_subtype(): void
    {
        $this->assertReusedFilterMatches(
            Filters::equal(
                'name',
                'Alice',
            ),
            [
                'cn' => true,
                'sn' => true,
                'cn;lang-en' => true,
                'mail' => false,
            ],
        );
    }

    public function test_a_reused_filter_still_matches_after_more_descriptions_than_are_remembered(): void
    {
        $filter = Filters::equal(
            'cn;lang-en',
            'Alice',
        );

        for ($i = 0; $i < 300; $i++) {
            $entry = new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute(
                    "cn;x-option-{$i}",
                    'Alice',
                ),
                new Attribute(
                    ($i % 2 === 0 ? 'cn;lang-en' : 'cn;lang-fr') . ";x-match-{$i}",
                    'Alice',
                ),
            );

            self::assertSame(
                $i % 2 === 0,
                $this->subject->evaluate(
                    $entry,
                    $filter,
                ),
            );
        }
    }

    public function test_an_or_wider_than_the_values_remembered_answers_for_each_entry(): void
    {
        $filter = Filters::or(...array_map(
            static fn(int $i): EqualityFilter => Filters::equal(
                'cn',
                "Person {$i}",
            ),
            range(
                1,
                200,
            ),
        ));

        foreach (['Person 150' => true, 'Person 5' => true, 'Someone Else' => false] as $name => $matches) {
            self::assertSame(
                $matches,
                $this->subject->evaluate(
                    new Entry(
                        new Dn('cn=x,dc=example,dc=com'),
                        new Attribute(
                            'cn',
                            $name,
                        ),
                    ),
                    $filter,
                ),
                $name,
            );
        }
    }

    public function test_a_reused_substring_filter_answers_for_each_entry(): void
    {
        $filter = Filters::contains(
            'cn',
            'lic',
        );

        foreach (['Alice' => true, 'Bob' => false, 'Felicity' => true] as $name => $matches) {
            self::assertSame(
                $matches,
                $this->subject->evaluate(
                    new Entry(
                        new Dn('cn=x,dc=example,dc=com'),
                        new Attribute(
                            'cn',
                            $name,
                        ),
                    ),
                    $filter,
                ),
                $name,
            );
        }
    }

    public function test_a_reused_equality_filter_answers_from_each_entrys_own_values(): void
    {
        $filter = Filters::equal(
            'cn',
            'Alice',
        );
        $cases = [
            'a differently cased value' => [true, ['ALICE']],
            'a value differing only in insignificant spaces' => [true, ['  alice ']],
            'the value among several' => [true, ['Bob', 'alice']],
            'another value' => [false, ['Bob']],
            'no value' => [false, []],
        ];

        foreach ($cases as $label => [$matches, $values]) {
            $attributes = $values === []
                ? [new Attribute(
                    'sn',
                    'Smith',
                )]
                : [new Attribute(
                    'cn',
                    ...$values,
                )];

            self::assertSame(
                $matches,
                $this->subject->evaluate(
                    new Entry(
                        new Dn('cn=x,dc=example,dc=com'),
                        ...$attributes,
                    ),
                    $filter,
                ),
                $label,
            );
        }
    }

    public function test_each_item_asserting_on_one_type_answers_for_itself(): void
    {
        $filter = Filters::and(
            Filters::equal(
                'cn',
                'Alice',
            ),
            Filters::equal(
                'cn',
                'Ally',
            ),
        );

        self::assertTrue($this->subject->evaluate(
            new Entry(
                new Dn('cn=x,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Alice',
                    'Ally',
                ),
            ),
            $filter,
        ));
        self::assertFalse($this->subject->evaluate(
            new Entry(
                new Dn('cn=x,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Alice',
                ),
            ),
            $filter,
        ));
    }

    public function test_an_or_of_equalities_on_one_type_matches_an_entry_holding_any_of_them(): void
    {
        $filter = Filters::or(...array_map(
            static fn(int $i): EqualityFilter => Filters::equal(
                'cn',
                $i === 150 ? 'Alice' : "Person {$i}",
            ),
            range(
                1,
                300,
            ),
        ));
        $cases = [
            'a differently spelled member' => [true, ['  ALICE ']],
            'a member among other values' => [true, ['Bob', 'person 7']],
            'no member' => [false, ['Bob']],
            'no value of the type' => [false, []],
        ];

        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($cases as $label => [$matches, $values]) {
                $attributes = $values === []
                    ? [new Attribute(
                        'sn',
                        'Smith',
                    )]
                    : [new Attribute(
                        'cn',
                        ...$values,
                    )];

                self::assertSame(
                    $matches,
                    $this->subject->evaluate(
                        new Entry(
                            new Dn('cn=x,dc=example,dc=com'),
                            ...$attributes,
                        ),
                        $filter,
                    ),
                    $label,
                );
            }
        }
    }

    public function test_an_or_merges_equalities_per_type_beside_its_other_children(): void
    {
        $filter = Filters::or(
            Filters::equal(
                'cn',
                'Alice',
            ),
            Filters::contains(
                'mail',
                'example.org',
            ),
            Filters::equal(
                'sn',
                'Smith',
            ),
            Filters::equal(
                'cn',
                'Ally',
            ),
            Filters::equal(
                'sn',
                'Jones',
            ),
        );
        $cases = [
            'a member of the second type' => [
                true,
                new Attribute(
                    'sn',
                    'jones',
                ),
            ],
            'a match for the other child' => [
                true,
                new Attribute(
                    'mail',
                    'bob@example.org',
                ),
            ],
            'neither' => [
                false,
                new Attribute(
                    'sn',
                    'Brown',
                ),
            ],
        ];

        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($cases as $label => [$matches, $attribute]) {
                self::assertSame(
                    $matches,
                    $this->subject->evaluate(
                        new Entry(
                            new Dn('cn=x,dc=example,dc=com'),
                            $attribute,
                        ),
                        $filter,
                    ),
                    $label,
                );
            }
        }
    }

    public function test_an_or_of_merged_equalities_and_an_undefined_item_is_undefined_when_none_match(): void
    {
        $members = [
            Filters::equal(
                'cn',
                'Alice',
            ),
            Filters::equal(
                'cn',
                'Ally',
            ),
        ];
        $withUndefined = [
            ...$members,
            Filters::equal(
                'unknownType',
                'x',
            ),
        ];
        $bob = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Bob',
            ),
        );
        $notMembers = Filters::not(Filters::or(...$members));
        $notWithUndefined = Filters::not(Filters::or(...$withUndefined));
        $orWithUndefined = Filters::or(...$withUndefined);

        for ($pass = 0; $pass < 2; $pass++) {
            self::assertTrue($this->subject->evaluate(
                $bob,
                $notMembers,
            ));
            self::assertFalse($this->subject->evaluate(
                $bob,
                $notWithUndefined,
            ));
            self::assertTrue($this->subject->evaluate(
                $this->entry,
                $orWithUndefined,
            ));
        }
    }

    #[DataProvider('orOnOneUndefinedDescriptionProvider')]
    public function test_a_reused_or_on_one_undefined_description_stays_undefined_in_both_polarities(
        FilterInterface $filter,
    ): void {
        $negated = Filters::not($filter);

        for ($pass = 0; $pass < 3; $pass++) {
            self::assertFalse($this->subject->evaluate(
                $this->entry,
                $filter,
            ));
            self::assertFalse($this->subject->evaluate(
                $this->entry,
                $negated,
            ));
        }
    }

    public static function orOnOneUndefinedDescriptionProvider(): Generator
    {
        yield 'a type the schema does not define' => [
            Filters::or(
                Filters::equal(
                    'bogus',
                    'a',
                ),
                Filters::equal(
                    'bogus',
                    'b',
                ),
            ),
        ];
        yield 'values the syntax rejects' => [
            Filters::or(
                Filters::equal(
                    'mail',
                    'bé@example.com',
                ),
                Filters::equal(
                    'mail',
                    'cé@example.com',
                ),
            ),
        ];
        yield 'a malformed description' => [
            Filters::or(
                Filters::equal(
                    'cn;',
                    'a',
                ),
                Filters::equal(
                    'cn;',
                    'b',
                ),
            ),
        ];
    }

    #[DataProvider('reusedFilterProvider')]
    public function test_a_reused_filter_matches_only_the_entry_holding_its_value(
        FilterInterface $filter,
        Entry $holding,
        Entry $lacking,
    ): void {
        for ($pass = 0; $pass < 3; $pass++) {
            self::assertFalse($this->subject->evaluate(
                $lacking,
                $filter,
            ));
            self::assertTrue($this->subject->evaluate(
                $holding,
                $filter,
            ));
        }
    }

    public static function reusedFilterProvider(): Generator
    {
        yield 'an or of equalities on a description with options' => [
            Filters::or(
                Filters::equal(
                    'cn;lang-en',
                    'Alice',
                ),
                Filters::equal(
                    'cn;lang-en',
                    'Ally',
                ),
            ),
            self::entryHolding(
                'cn;lang-en',
                'ally',
            ),
            self::entryHolding(
                'cn',
                'Alice',
            ),
        ];
        yield 'an or of equalities on entryDN' => [
            Filters::or(
                Filters::equal(
                    'entryDN',
                    'cn=Alice,dc=example,dc=com',
                ),
                Filters::equal(
                    'entryDN',
                    'cn=Ally,dc=example,dc=com',
                ),
            ),
            new Entry(
                new Dn('CN=Alice,DC=example,DC=com'),
                new Attribute(
                    'cn',
                    'Alice',
                ),
            ),
            new Entry(
                new Dn('cn=Bob,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Bob',
                ),
            ),
        ];
        yield 'a greaterThanOrEqual first seen on an entry lacking the type' => [
            Filters::greaterThanOrEqual(
                'uidNumber',
                '200',
            ),
            self::entryHolding(
                'uidNumber',
                '1001',
            ),
            self::entryHolding(
                'sn',
                'Smith',
            ),
        ];
        yield 'a substring first seen on an entry lacking the type' => [
            Filters::startsWith(
                'cn',
                'Al',
            ),
            self::entryHolding(
                'cn',
                'Alice',
            ),
            self::entryHolding(
                'sn',
                'Smith',
            ),
        ];
    }

    public function test_a_reused_filter_with_an_invalid_assertion_is_undefined_for_every_entry(): void
    {
        $filter = Filters::not(Filters::equal(
            'uidNumber',
            'not-a-number',
        ));

        self::assertFalse($this->subject->evaluate(
            $this->uidNumberEntry(),
            $filter,
        ));
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public function test_a_rule_without_a_canonical_key_compares_each_value_through_its_rule(): void
    {
        $filter = Filters::equal(
            'createTimestamp',
            '202601011300+0100',
        );

        $cases = [
            '20260101120000Z' => true,
            '2026010112Z' => true,
            '20260101130000Z' => false,
        ];

        foreach ($cases as $stored => $matches) {
            self::assertSame(
                $matches,
                $this->subject->evaluate(
                    new Entry(
                        new Dn('cn=x,dc=example,dc=com'),
                        new Attribute(
                            'createTimestamp',
                            $stored,
                        ),
                    ),
                    $filter,
                ),
                $stored,
            );
        }
    }

    public function test_a_reused_dn_attributes_filter_answers_from_each_entrys_own_dn(): void
    {
        $filter = Filters::and(
            Filters::extensible(
                'ou',
                'people',
                null,
                true,
            ),
            Filters::extensible(
                'dc',
                'example',
                null,
                true,
            ),
        );

        self::assertTrue($this->subject->evaluate(
            new Entry(new Dn('cn=Alice,ou=people,dc=example,dc=com')),
            $filter,
        ));
        self::assertFalse($this->subject->evaluate(
            new Entry(new Dn('cn=Admins,ou=groups,dc=example,dc=com')),
            $filter,
        ));
        self::assertTrue($this->subject->evaluate(
            new Entry(new Dn('cn=Bob,ou=people,dc=example,dc=com')),
            $filter,
        ));
    }

    public function test_a_description_longer_than_any_type_name_is_still_matched(): void
    {
        $description = 'cn;x-' . str_repeat(
            'o',
            600,
        );
        $filter = Filters::equal(
            $description,
            'Alice',
        );

        self::assertTrue($this->subject->evaluate(
            new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute(
                    $description,
                    'Alice',
                ),
            ),
            $filter,
        ));
        self::assertFalse($this->subject->evaluate(
            new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Alice',
                ),
            ),
            $filter,
        ));
    }

    public function test_a_defined_type_still_matches_after_more_undefined_descriptions_than_are_remembered(): void
    {
        for ($i = 0; $i < 1100; $i++) {
            self::assertFalse($this->subject->evaluate(
                $this->entry,
                Filters::equal(
                    "undefinedType{$i}",
                    'Alice',
                ),
            ));
        }

        self::assertTrue($this->subject->evaluate(
            $this->entry,
            Filters::equal(
                'cn',
                'Alice',
            ),
        ));
    }

    public function test_a_reused_derived_attribute_filter_named_by_oid_answers_for_each_entry(): void
    {
        $filter = Filters::equal(
            '1.3.6.1.1.20',
            'cn=Alice,dc=example,dc=com',
        );
        $alice = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Alice',
            ),
        );
        $bob = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Bob',
            ),
        );

        for ($i = 0; $i < 3; $i++) {
            self::assertTrue($this->subject->evaluate(
                $alice,
                $filter,
            ));
            self::assertFalse($this->subject->evaluate(
                $bob,
                $filter,
            ));
        }
    }

    /**
     * Guards against evaluate() stashing compiled state on the filter; serialize catches nested composite mutations too.
     */
    public function test_filter_is_not_mutated_by_evaluation(): void
    {
        $filter = Filters::and(
            Filters::equal('cn', 'Alice'),
            Filters::or(
                Filters::equal('sn', 'Smith'),
                Filters::greaterThanOrEqual('uidNumber', '100'),
            ),
        );
        $snapshot = serialize($filter);

        $this->subject->evaluate($this->entry, $filter);
        $this->subject->evaluate($this->entry, $filter);

        self::assertSame(
            $snapshot,
            serialize($filter),
        );
    }

    public function test_substring_filter_is_not_mutated_by_evaluation(): void
    {
        $filter = (new SubstringFilter('mail'))
            ->setStartsWith('alice')
            ->setContains('example')
            ->setEndsWith('com');
        $snapshot = serialize($filter);

        $this->subject->evaluate($this->entry, $filter);
        $this->subject->evaluate($this->entry, $filter);

        self::assertSame(
            $snapshot,
            serialize($filter),
        );
    }

    public function test_schema_equality_uses_octet_string_match_for_userpassword(): void
    {
        $subject = $this->fromContainer(FilterEvaluatorInterface::class);
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', 'Secret'),
        );

        self::assertTrue(
            $subject->evaluate($entry, Filters::equal('userPassword', 'Secret')),
        );
        self::assertFalse(
            $subject->evaluate($entry, Filters::equal('userPassword', 'secret')),
        );
    }

    public function test_schema_equality_collapses_whitespace_for_cn(): void
    {
        $subject = $this->fromContainer(FilterEvaluatorInterface::class);
        $entry = new Entry(
            new Dn('cn=Foo  Bar,dc=example,dc=com'),
            new Attribute('cn', 'Foo  Bar'),
        );

        self::assertTrue(
            $subject->evaluate($entry, Filters::equal('cn', 'foo bar')),
        );
        self::assertTrue(
            $subject->evaluate($entry, Filters::equal('cn', 'foo   bar')),
        );
    }

    public function test_schema_substring_matches_across_collapsed_spaces(): void
    {
        $subject = $this->fromContainer(FilterEvaluatorInterface::class);
        $entry = new Entry(
            new Dn('cn=Foo  Bar Baz,dc=example,dc=com'),
            new Attribute('cn', 'Foo  Bar Baz'),
        );

        self::assertTrue(
            $subject->evaluate(
                $entry,
                (new SubstringFilter('cn'))->setStartsWith('foo bar'),
            ),
        );
    }

    public function test_schema_matching_rule_filter_resolves_non_hardcoded_oid(): void
    {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('uidNumber', '1001'),
        );

        self::assertTrue($this->subject->evaluate(
            $entry,
            new MatchingRuleFilter('2.5.13.14', 'uidNumber', '1001'),
        ));
        self::assertFalse($this->subject->evaluate(
            $entry,
            new MatchingRuleFilter('2.5.13.14', 'uidNumber', '1002'),
        ));
    }

    public function test_without_schema_a_non_hardcoded_matching_rule_is_undefined(): void
    {
        self::assertFalse(
            $this->subject->evaluate(
                $this->entry,
                new MatchingRuleFilter('2.5.13.14', 'cn', 'Alice'),
            ),
        );
    }

    public function test_schema_gte_uses_digit_heuristic_for_attribute_unknown_to_schema(): void
    {
        $subject = $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: TestServerOptions::unvalidatedCore(),
        );
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('uidNumber', '99'),
        );

        self::assertFalse($subject->evaluate(
            $entry,
            Filters::greaterThanOrEqual('uidNumber', '100'),
        ));
    }

    /**
     * uidNumber has INTEGER syntax but no ORDERING in RFC 2307; '50' >= '100' is false numerically yet true
     * lexically, so this proves the syntax drives numeric ordering rather than the string default.
     */
    public function test_schema_gte_infers_numeric_ordering_from_integer_syntax(): void
    {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('uidNumber', '50'),
        );

        self::assertFalse($this->subject->evaluate(
            $entry,
            Filters::greaterThanOrEqual('uidNumber', '100'),
        ));
    }

    #[DataProvider('invalidAssertionValueProvider')]
    public function test_an_assertion_value_the_syntax_rejects_is_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->uidNumberEntry(),
            $filter,
        ));
    }

    /**
     * Undefined is excluded under negation too, so both polarities answer the same way (RFC 4511 4.5.1.7).
     */
    #[DataProvider('invalidAssertionValueProvider')]
    public function test_a_negated_assertion_value_the_syntax_rejects_is_still_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->uidNumberEntry(),
            Filters::not($filter),
        ));
    }

    #[DataProvider('malformedDescriptionFilterProvider')]
    public function test_an_item_naming_a_malformed_description_is_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    #[DataProvider('malformedDescriptionFilterProvider')]
    public function test_a_negated_item_naming_a_malformed_description_stays_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::not($filter),
        ));
    }

    public function test_an_or_still_matches_through_a_branch_beside_a_malformed_description(): void
    {
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            Filters::or(
                Filters::equal(
                    'cn',
                    'Alice',
                ),
                Filters::equal(
                    'cn;',
                    'Alice',
                ),
            ),
        ));
    }

    public static function malformedDescriptionFilterProvider(): Generator
    {
        yield 'an empty option on an equality' => [
            Filters::equal(
                'cn;',
                'Alice',
            ),
        ];
        yield 'an empty option on a presence' => [
            Filters::present('cn;'),
        ];
        yield 'an empty option on a substring' => [
            Filters::startsWith(
                'cn;',
                'Al',
            ),
        ];
        yield 'an empty option on an extensible match' => [
            Filters::extensible(
                'cn;',
                'Alice',
                null,
            ),
        ];
        yield 'an empty option on an extensible match with a rule' => [
            Filters::extensible(
                'cn;',
                'Alice',
                MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            ),
        ];
        yield 'an empty option on a greaterThanOrEqual' => [
            Filters::greaterThanOrEqual(
                'cn;',
                'Alice',
            ),
        ];
        yield 'an empty option on a lessThanOrEqual' => [
            Filters::lessThanOrEqual(
                'cn;',
                'Alice',
            ),
        ];
        yield 'an empty option on an approximate' => [
            Filters::approximate(
                'cn;',
                'Alice',
            ),
        ];
        yield 'a space in the type' => [
            Filters::equal(
                'c n',
                'Alice',
            ),
        ];
    }

    public static function invalidAssertionValueProvider(): Generator
    {
        yield 'equality' => [
            Filters::equal(
                'uidNumber',
                'abc',
            ),
        ];
        yield 'greaterThanOrEqual' => [
            Filters::greaterThanOrEqual(
                'uidNumber',
                'abc',
            ),
        ];
        yield 'lessThanOrEqual' => [
            Filters::lessThanOrEqual(
                'uidNumber',
                'abc',
            ),
        ];
        yield 'approximate' => [
            new ApproximateFilter(
                'uidNumber',
                'abc',
            ),
        ];
        yield 'an extensible match with an ordering rule' => [
            Filters::extensible(
                'uidNumber',
                'abc',
                MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
                false,
            ),
        ];
        yield 'an extensible match with bitAnd' => [
            Filters::extensible(
                'uidNumber',
                'abc',
                MatchingRuleOid::OID_BIT_AND_MATCH,
                false,
            ),
        ];
        yield 'an extensible match with a signed integer' => [
            Filters::extensible(
                'uidNumber',
                '+100',
                MatchingRuleOid::OID_INTEGER_MATCH,
                false,
            ),
        ];
        yield 'an extensible match without a rule' => [
            Filters::extensible(
                'uidNumber',
                '+100',
                null,
                false,
            ),
        ];
    }

    public function test_bit_and_does_not_match_a_value_that_is_not_an_integer(): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::extensible(
                'cn',
                '0',
                MatchingRuleOid::OID_BIT_AND_MATCH,
                false,
            ),
        ));
    }

    public function test_a_conforming_assertion_value_is_unaffected(): void
    {
        $entry = $this->uidNumberEntry();

        self::assertTrue($this->subject->evaluate(
            $entry,
            Filters::equal('uidNumber', '100'),
        ));
        self::assertFalse($this->subject->evaluate(
            $entry,
            Filters::not(Filters::equal('uidNumber', '100')),
        ));
    }

    /**
     * A present filter carries no assertion value, so it cannot be Undefined for this reason.
     */
    public function test_a_present_filter_is_not_subject_to_the_assertion_syntax_check(): void
    {
        self::assertTrue($this->subject->evaluate(
            $this->uidNumberEntry(),
            Filters::present('uidNumber'),
        ));
    }

    /**
     * A substring fragment is a portion of a value rather than a whole one, so it is not held to the type's syntax.
     *
     * The type is built here because no shipped schema pairs a SUBSTR rule with a syntax a fragment can violate.
     */
    public function test_a_substring_fragment_is_not_subject_to_the_assertion_syntax_check(): void
    {
        $subject = $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: TestServerOptions::unvalidated(
                SchemaResource::Core,
                FixedSchemaSource::withAttributeTypes(new AttributeType(
                    oid: '1.3.6.1.4.1.99999.5.1',
                    names: ['serialCode'],
                    equalityOid: MatchingRuleOid::OID_INTEGER_MATCH,
                    substringOid: MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH,
                    syntaxOid: SyntaxOid::OID_INTEGER,
                )),
            ),
        );
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('serialCode', '-50'),
        );

        // A lone hyphen is not a valid INTEGER, so an equality assertion carrying it would be Undefined.
        self::assertTrue($subject->evaluate(
            $entry,
            Filters::startsWith('serialCode', '-'),
        ));
    }

    /**
     * RFC 4511 4.5.1.7: a substring item applies the type's SUBSTR rule, so a type declaring none is Undefined.
     */
    #[DataProvider('substringWithoutRuleProvider')]
    public function test_a_substring_on_a_type_with_no_substring_rule_is_undefined(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    /**
     * Undefined is excluded under negation too, so both polarities answer the same way.
     */
    #[DataProvider('substringWithoutRuleProvider')]
    public function test_a_negated_substring_on_a_type_with_no_substring_rule_is_still_undefined(
        FilterInterface $filter,
    ): void {
        self::assertFalse($this->subject->evaluate(
            $this->entry,
            Filters::not($filter),
        ));
    }

    public static function substringWithoutRuleProvider(): Generator
    {
        yield 'integer syntax' => [
            Filters::startsWith(
                'uidNumber',
                '1',
            ),
        ];
        yield 'dn syntax' => [
            Filters::startsWith(
                'member',
                'cn=',
            ),
        ];
        yield 'derived from the entry' => [
            Filters::endsWith(
                'entryDN',
                'dc=com',
            ),
        ];
    }

    /**
     * The control for the case above: a type that does declare a SUBSTR rule still answers normally.
     */
    #[DataProvider('substringWithRuleProvider')]
    public function test_a_substring_on_a_type_declaring_a_substring_rule_still_matches(FilterInterface $filter): void
    {
        self::assertTrue($this->subject->evaluate(
            $this->entry,
            $filter,
        ));
    }

    public static function substringWithRuleProvider(): Generator
    {
        yield 'declared directly' => [
            Filters::startsWith(
                'cn',
                'Al',
            ),
        ];
        yield 'declared on an ia5 type' => [
            Filters::endsWith(
                'mail',
                '@example.com',
            ),
        ];
        yield 'covering a subtype value' => [
            Filters::startsWith(
                'name',
                'Al',
            ),
        ];
    }

    public function test_a_substring_rule_is_inherited_through_the_sup_chain(): void
    {
        $subject = $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: TestServerOptions::unvalidated(
                SchemaResource::Core,
                FixedSchemaSource::withAttributeTypes(new AttributeType(
                    oid: '1.3.6.1.4.1.99999.5.2',
                    names: ['nickName'],
                    equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
                    superTypeOid: '2.5.4.41',
                )),
            ),
        );
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('nickName', 'Ali'),
        );

        self::assertTrue($subject->evaluate(
            $entry,
            Filters::startsWith('nickName', 'Al'),
        ));
    }

    /**
     * RFC 5020: entryDN is derived from the entry, so it matches whether or not the request asked for it.
     */
    #[DataProvider('entryDnFilterProvider')]
    public function test_entry_dn_is_filterable(
        FilterInterface $filter,
        bool $expected,
    ): void {
        $entry = new Entry(
            new Dn('cn=Smith\, John,dc=foo,dc=bar'),
            new Attribute('cn', 'Smith, John'),
        );

        self::assertSame(
            $expected,
            $this->subject->evaluate($entry, $filter),
        );
    }

    public static function entryDnFilterProvider(): Generator
    {
        yield 'exact' => [
            Filters::equal(
                'entryDN',
                'cn=Smith\, John,dc=foo,dc=bar',
            ),
            true,
        ];
        yield 'compared as a dn rather than a string' => [
            Filters::equal(
                'entryDN',
                'CN=Smith\, John,DC=foo,DC=bar',
            ),
            true,
        ];
        yield 'by oid' => [
            Filters::equal(
                '1.3.6.1.1.20',
                'cn=Smith\, John,dc=foo,dc=bar',
            ),
            true,
        ];
        yield 'another entry dn' => [
            Filters::equal(
                'entryDN',
                'cn=other,dc=foo,dc=bar',
            ),
            false,
        ];
        yield 'negated another entry dn' => [
            Filters::not(
                Filters::equal(
                    'entryDN',
                    'cn=other,dc=foo,dc=bar',
                ),
            ),
            true,
        ];
        yield 'present' => [
            Filters::present('entryDN'),
            true,
        ];
        // entryDN declares no SUBSTR rule, so a substring item on it is Undefined in both polarities.
        yield 'substring' => [
            Filters::endsWith(
                'entryDN',
                'dc=foo,dc=bar',
            ),
            false,
        ];
        yield 'negated substring' => [
            Filters::not(
                Filters::endsWith(
                    'entryDN',
                    'dc=foo,dc=bar',
                ),
            ),
            false,
        ];
    }

    /**
     * @return iterable<string, array{FilterInterface, ?UndefinedCause}>
     */
    public static function undefinedCauseProvider(): iterable
    {
        yield 'unrecognized type' => [
            Filters::equal('shoeSize', '9'),
            UndefinedCause::UnrecognizedAttributeType,
        ];
        yield 'unrecognized type under a present filter' => [
            Filters::present('shoeSize'),
            UndefinedCause::UnrecognizedAttributeType,
        ];
        yield 'malformed description of a defined type' => [
            Filters::equal(
                'cn;',
                'Alice',
            ),
            UndefinedCause::UnrecognizedAttributeType,
        ];
        yield 'assertion value the syntax rejects' => [
            Filters::equal('uidNumber', 'abc'),
            UndefinedCause::InvalidAssertionValue,
        ];
        yield 'matching value' => [
            Filters::equal('cn', 'Alice'),
            null,
        ];
        yield 'differing value' => [
            Filters::equal('cn', 'Nobody'),
            null,
        ];
        // A defined type the entry happens to lack is False, which only an entry can decide.
        yield 'defined type the entry lacks' => [
            Filters::equal('description', 'anything'),
            null,
        ];
        yield 'composite' => [
            Filters::and(Filters::equal('cn', 'Alice')),
            null,
        ];
    }

    #[DataProvider('undefinedCauseProvider')]
    public function test_the_undefined_cause_is_reported_without_an_entry(
        FilterInterface $filter,
        ?UndefinedCause $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->undefinedCause($filter),
        );
    }

    public function test_an_ordering_item_on_a_description_with_options_orders_by_its_type(): void
    {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute(
                'uidNumber;x-tag',
                '1001',
            ),
        );

        self::assertSame(
            [true, false],
            [
                $this->subject->evaluate(
                    $entry,
                    Filters::greaterThanOrEqual(
                        'uidNumber;x-tag',
                        '200',
                    ),
                ),
                $this->subject->evaluate(
                    $entry,
                    Filters::lessThanOrEqual(
                        'uidNumber;x-tag',
                        '200',
                    ),
                ),
            ],
        );
    }

    #[DataProvider('undefinedDescriptorProvider')]
    public function test_an_extensible_match_on_an_undefined_descriptor_is_undefined_as_equality_is(
        MatchingRuleFilter $filter,
    ): void {
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute(
                'objectClass',
                'person',
                'top',
            ),
        );

        self::assertSame(
            [false, false],
            [
                $this->subject->evaluate(
                    $entry,
                    $filter,
                ),
                $this->subject->evaluate(
                    $entry,
                    Filters::not($filter),
                ),
            ],
        );
    }

    public static function undefinedDescriptorProvider(): Generator
    {
        yield 'no rule' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                null,
            ),
        ];
        yield 'objectIdentifierMatch by oid' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                MatchingRuleOid::OID_OBJECT_IDENTIFIER_MATCH,
            ),
        ];
        yield 'objectIdentifierMatch by name' => [
            Filters::extensible(
                'objectClass',
                'bogusClass',
                'objectIdentifierMatch',
            ),
        ];
    }

    public function test_an_undefined_type_outside_strict_matches_presence_and_equality_by_its_octets(): void
    {
        $subject = $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: TestServerOptions::validated(
                SchemaValidationMode::Lenient,
                SchemaResource::Core,
            ),
        );
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute(
                'shoeSize',
                'Nine',
            ),
        );
        $substring = Filters::startsWith(
            'shoeSize',
            'Ni',
        );

        self::assertSame(
            [true, false, true, false, false],
            [
                $subject->evaluate(
                    $entry,
                    Filters::equal(
                        'shoeSize',
                        'Nine',
                    ),
                ),
                $subject->evaluate(
                    $entry,
                    Filters::equal(
                        'shoeSize',
                        'nine',
                    ),
                ),
                $subject->evaluate(
                    $entry,
                    Filters::present('shoeSize'),
                ),
                $subject->evaluate(
                    $entry,
                    $substring,
                ),
                $subject->evaluate(
                    $entry,
                    Filters::not($substring),
                ),
            ],
        );
    }

    #[DataProvider('preparedOnceProvider')]
    public function test_an_item_prepares_its_assertion_once_for_every_value_of_an_entry(
        FilterInterface $filter,
        string $preparation,
    ): void {
        $this->evaluatorPreparing(
            $preparation,
            self::once(),
            comparesValues: false,
        )->evaluate(
            $this->ruleUnderTestEntry(
                'alpha',
                'beta',
                'gamma',
            ),
            $filter,
        );
    }

    #[DataProvider('preparedOnceProvider')]
    public function test_an_item_prepares_its_assertion_once_it_meets_a_value_in_another_entry(
        FilterInterface $filter,
        string $preparation,
    ): void {
        $subject = $this->evaluatorPreparing(
            $preparation,
            self::once(),
        );

        foreach (['alpha', 'beta', 'gamma'] as $value) {
            $subject->evaluate(
                $this->ruleUnderTestEntry($value),
                $filter,
            );
        }
    }

    #[DataProvider('preparedOnceProvider')]
    public function test_an_item_tested_against_one_value_compares_it_without_preparing(
        FilterInterface $filter,
        string $preparation,
    ): void {
        $this->evaluatorPreparing(
            $preparation,
            self::never(),
        )->evaluate(
            $this->ruleUnderTestEntry('alpha'),
            $filter,
        );
    }

    public static function preparedOnceProvider(): Generator
    {
        yield 'an ordering item' => [
            Filters::lessThanOrEqual(
                RuleUnderTestSchema::ATTRIBUTE,
                'a',
            ),
            'prepare',
        ];
        yield 'an extensible match item' => [
            Filters::extensible(
                RuleUnderTestSchema::ATTRIBUTE,
                'delta',
                RuleUnderTestSchema::EQUALITY,
            ),
            'prepare',
        ];
        yield 'an equality item whose rule has no canonical key' => [
            Filters::equal(
                RuleUnderTestSchema::ATTRIBUTE,
                'delta',
            ),
            'prepare',
        ];
        yield 'a substring item' => [
            Filters::contains(
                RuleUnderTestSchema::ATTRIBUTE,
                'zz',
            ),
            'prepareSubstring',
        ];
    }

    /**
     * An evaluator whose test type's rules prepare through a mock expecting the given preparations.
     */
    private function evaluatorPreparing(
        string $preparation,
        InvocationOrder $preparations,
        bool $comparesValues = true,
    ): FilterEvaluatorInterface {
        $rule = new CaseIgnoreComparator();
        $comparator = $this->createMock(MatchingRuleComparatorInterface::class);
        $comparator->expects($preparations)
            ->method($preparation)
            ->willReturnCallback($rule->$preparation(...));

        if (!$comparesValues) {
            foreach (['equals', 'compare', 'substringMatches'] as $comparison) {
                $comparator->expects(self::never())->method($comparison);
            }
        }

        return $this->fromContainer(
            FilterEvaluatorInterface::class,
            options: RuleUnderTestSchema::options($comparator),
        );
    }

    private function ruleUnderTestEntry(string ...$values): Entry
    {
        return new Entry(
            new Dn('cn=x,dc=example,dc=com'),
            new Attribute(
                RuleUnderTestSchema::ATTRIBUTE,
                ...$values,
            ),
        );
    }

    private static function entryHolding(
        string $description,
        string $value,
    ): Entry {
        return new Entry(
            new Dn('cn=x,dc=example,dc=com'),
            new Attribute(
                $description,
                $value,
            ),
        );
    }

    private function uidNumberEntry(): Entry
    {
        return new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('uidNumber', '100'),
        );
    }

    /**
     * @param array<string, bool> $expected Whether an entry holding the value under each description matches.
     */
    private function assertReusedFilterMatches(
        FilterInterface $filter,
        array $expected,
    ): void {
        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($expected as $description => $matches) {
                $entry = new Entry(
                    new Dn('cn=Alice,dc=example,dc=com'),
                    new Attribute(
                        $description,
                        'Alice',
                    ),
                );

                self::assertSame(
                    $matches,
                    $this->subject->evaluate(
                        $entry,
                        $filter,
                    ),
                    $description,
                );
            }
        }
    }
}
