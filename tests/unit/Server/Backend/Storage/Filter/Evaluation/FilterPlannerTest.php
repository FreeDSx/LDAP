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

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\AssertionPreconditions;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlan;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlanner;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\ItemRules;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function spl_object_id;

final class FilterPlannerTest extends TestCase
{
    use ServerContainerTrait;

    private FilterPlanner $subject;

    protected function setUp(): void
    {
        $this->subject = new FilterPlanner(
            $this->fromContainer(AssertionPreconditions::class),
            $this->fromContainer(ItemRules::class),
            $this->fromContainer(EqualityComparatorResolver::class),
        );
    }

    #[DataProvider('presenceProvider')]
    public function test_a_presence_item_is_answerable_only_on_a_recognized_description(
        PresentFilter $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->presence($filter),
        );
    }

    public static function presenceProvider(): Generator
    {
        yield 'a defined type' => [
            Filters::present('cn'),
            true,
        ];
        yield 'an undefined type' => [
            Filters::present('shoeSize'),
            false,
        ];
        yield 'a malformed description' => [
            Filters::present('cn;'),
            false,
        ];
    }

    #[DataProvider('equalityProvider')]
    public function test_an_equality_item_is_planned_as_its_canonical_key_or_undefined(
        EqualityFilter|ApproximateFilter $filter,
        string|bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->equality($filter),
        );
    }

    public static function equalityProvider(): Generator
    {
        yield 'a rule with a canonical key' => [
            Filters::equal(
                'cn',
                '  ALICE  Smith ',
            ),
            'alice smith',
        ];
        yield 'an approximate item, planned as equality' => [
            Filters::approximate(
                'cn',
                'Alice',
            ),
            'alice',
        ];
        yield 'a rule compared without a key' => [
            Filters::equal(
                'createTimestamp',
                '20260101120000Z',
            ),
            true,
        ];
        yield 'an undefined type' => [
            Filters::equal(
                'shoeSize',
                '9',
            ),
            false,
        ];
        yield 'a value the syntax rejects' => [
            Filters::equal(
                'uidNumber',
                'abc',
            ),
            false,
        ];
        yield 'an unknown descriptor' => [
            Filters::equal(
                'objectClass',
                'bogusClass',
            ),
            false,
        ];
    }

    public function test_the_equality_rule_of_a_description_is_the_rule_of_its_type(): void
    {
        self::assertTrue($this->subject->equalityRule('cn;lang-en')->equals(
            'Alice  Smith',
            'alice smith',
        ));
    }

    #[DataProvider('substringProvider')]
    public function test_a_substring_item_is_planned_as_its_substr_rule_or_undefined(
        SubstringFilter $filter,
        string|false $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->substring($filter),
        );
    }

    public static function substringProvider(): Generator
    {
        yield 'a type declaring a substr rule' => [
            Filters::startsWith(
                'cn',
                'Al',
            ),
            MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH,
        ];
        yield 'a type declaring none' => [
            Filters::startsWith(
                'uidNumber',
                '1',
            ),
            false,
        ];
        yield 'an undefined type' => [
            Filters::startsWith(
                'shoeSize',
                '9',
            ),
            false,
        ];
        yield 'a malformed description' => [
            Filters::startsWith(
                'cn;',
                'Al',
            ),
            false,
        ];
    }

    public function test_a_substring_assertion_tests_values_with_the_planned_rule(): void
    {
        $rule = $this->subject->substringRule(MatchingRuleOid::OID_CASE_IGNORE_SUBSTRINGS_MATCH);

        self::assertTrue($rule->substringMatches(
            'Alice',
            $this->subject->substringAssertion(Filters::startsWith(
                'cn',
                'al',
            )),
        ));
    }

    #[DataProvider('orderingProvider')]
    public function test_an_ordered_item_is_answerable_only_on_a_recognized_type_and_conforming_value(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->ordering($filter),
        );
    }

    public static function orderingProvider(): Generator
    {
        yield 'a conforming value' => [
            Filters::greaterThanOrEqual(
                'uidNumber',
                '100',
            ),
            true,
        ];
        yield 'a value the syntax rejects' => [
            Filters::lessThanOrEqual(
                'uidNumber',
                'abc',
            ),
            false,
        ];
        yield 'an undefined type' => [
            Filters::greaterThanOrEqual(
                'shoeSize',
                '9',
            ),
            false,
        ];
    }

    public function test_an_ordered_item_compares_by_the_ordering_of_its_type(): void
    {
        $comparator = $this->subject->orderingComparator(Filters::greaterThanOrEqual(
            'uidNumber',
            '100',
        ));

        self::assertLessThan(
            0,
            $comparator->compare(
                '9',
                '10',
            ),
        );
    }

    #[DataProvider('undefinedMatcherProvider')]
    public function test_an_extensible_match_item_with_no_usable_rule_or_value_is_undefined(
        MatchingRuleFilter $filter,
    ): void {
        self::assertFalse($this->subject->extensibleRule($filter));
    }

    public function test_a_bit_mask_past_the_64_bit_range_is_undefined_under_a_schema_not_defining_the_rule(): void
    {
        $planner = $this->fromContainer(
            FilterPlanner::class,
            options: TestServerOptions::unvalidated(FixedSchemaSource::withAttributeTypes(new AttributeType(
                '1.3.6.1.4.1.32473.9.1',
                ['flags'],
            ))),
        );

        self::assertFalse($planner->extensibleRule(Filters::extensible(
            'flags',
            '9223372036854775808',
            MatchingRuleOid::OID_BIT_AND_MATCH,
        )));
    }

    public static function undefinedMatcherProvider(): Generator
    {
        yield 'an undefined type' => [
            Filters::extensible(
                'shoeSize',
                '9',
                MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            ),
        ];
        yield 'an unrecognized rule' => [
            Filters::extensible(
                'cn',
                'Alice',
                '1.2.3.4.5',
            ),
        ];
        yield 'a value the rule rejects' => [
            Filters::extensible(
                'uidNumber',
                'abc',
                MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            ),
        ];
        yield 'a bit mask past the 64-bit range' => [
            Filters::extensible(
                'uidNumber',
                '9223372036854775808',
                MatchingRuleOid::OID_BIT_AND_MATCH,
            ),
        ];
    }

    public function test_an_extensible_match_item_is_planned_as_the_matcher_of_its_rule(): void
    {
        $rule = $this->subject->extensibleRule(Filters::extensible(
            'cn',
            'Alice',
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
        ));

        self::assertNotFalse($rule);
        self::assertTrue($rule->prepare('alice')->matches('ALICE'));
    }

    public function test_an_or_merges_only_the_equality_items_sharing_a_description(): void
    {
        $sharedFirst = Filters::equal(
            'cn',
            'Alice',
        );
        $sharedSecond = Filters::approximate(
            'cn',
            'Ally',
        );
        $alone = Filters::equal(
            'sn',
            'Smith',
        );
        $substring = Filters::contains(
            'mail',
            'example',
        );

        $grouping = $this->subject->grouping(
            new FilterPlan(),
            Filters::or(
                $sharedFirst,
                $alone,
                $sharedSecond,
                $substring,
            ),
        );

        self::assertSame(
            ['cn' => ['alice' => true, 'ally' => true]],
            $grouping->keySets,
        );
        self::assertSame(
            [$alone, $substring],
            $grouping->ungrouped,
        );
    }

    public function test_an_or_keeps_items_sharing_an_undefined_description_apart(): void
    {
        $first = Filters::equal(
            'shoeSize',
            '9',
        );
        $second = Filters::equal(
            'shoeSize',
            '10',
        );

        $grouping = $this->subject->grouping(
            new FilterPlan(),
            Filters::or(
                $first,
                $second,
            ),
        );

        self::assertSame(
            [],
            $grouping->keySets,
        );
        self::assertSame(
            [$first, $second],
            $grouping->ungrouped,
        );
    }

    public function test_an_or_merges_the_keys_the_plan_already_holds(): void
    {
        $first = Filters::equal(
            'cn',
            'Alice',
        );
        $second = Filters::equal(
            'cn',
            'Ally',
        );
        $plan = new FilterPlan();
        $plan->equalities[spl_object_id($first)] = 'planned';

        $grouping = $this->subject->grouping(
            $plan,
            Filters::or(
                $first,
                $second,
            ),
        );

        self::assertSame(
            ['cn' => ['planned' => true, 'ally' => true]],
            $grouping->keySets,
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::validated(
            SchemaValidationMode::Strict,
            SchemaResource::Core,
            SchemaResource::Nis,
        );
    }
}
