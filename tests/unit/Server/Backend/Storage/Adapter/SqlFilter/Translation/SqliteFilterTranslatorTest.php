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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContext;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\UidLinkSchema;

final class SqliteFilterTranslatorTest extends TestCase
{
    private FilterTranslatorInterface $subject;

    private AttributeContextInterface $schemaContext;

    private ServerOptions $options;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::validatedCore(SchemaValidationMode::Strict)->setDatabaseConfig(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:')->setSubstringIndexMode(SubstringIndexMode::None),
        ));
        $this->schemaContext = Container::forServer($this->options)->get(AttributeContextInterface::class);
        $this->subject = $this->translator($this->attributeContext());
    }

    public function test_present_emits_sidecar_presence_exists(): void
    {
        $result = $this->subject->translate(new PresentFilter('cn'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'FROM entry_attribute_values s',
            $result->sql,
        );
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
    }

    public function test_present_lowercases_attribute_name(): void
    {
        $result = $this->subject->translate(new PresentFilter('objectClass'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'objectclass'",
            $result->sql,
        );
    }

    public function test_equality_emits_sidecar_value_equality(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            's.value_lower = ?',
            $result->sql,
        );
        self::assertSame(
            ['alice'],
            $result->params,
        );
    }

    public function test_leaf_correlated_sql_is_an_exists_form(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertNotNull($result->correlatedSql);
        self::assertStringContainsString(
            'EXISTS (',
            $result->correlatedSql,
        );
        // The sidecar column is named apart from the outer one so this cannot bind to the inner scope.
        self::assertStringContainsString(
            's.owner_entry_id = entry_id',
            $result->correlatedSql,
        );
        self::assertStringNotContainsString(
            'entry_id IN (',
            $result->correlatedSql,
        );
    }

    public function test_and_composes_correlated_exists_with_and(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new EqualityFilter('cn', 'Alice'),
            new EqualityFilter('sn', 'Smith'),
        ));

        self::assertNotNull($result);
        self::assertNotNull($result->correlatedSql);
        self::assertSame(
            2,
            substr_count($result->correlatedSql, 'EXISTS ('),
        );
        self::assertStringContainsString(
            ') AND (',
            $result->correlatedSql,
        );
    }

    public function test_or_composes_correlated_exists_with_or(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'sn',
                'Bob',
            ),
        ));

        self::assertNotNull($result);
        self::assertNotNull($result->correlatedSql);
        self::assertStringContainsString(
            ') OR (',
            $result->correlatedSql,
        );
    }

    public function test_an_empty_or_is_the_absolute_false_and_exact(): void
    {
        $result = $this->subject->translate(new OrFilter());

        self::assertSame(
            ['1 = 0', true, '1 = 0'],
            [$result?->sql, $result?->isExact, $result?->correlatedSql],
        );
    }

    public function test_negating_an_empty_or_selects_every_row_exactly(): void
    {
        $result = $this->subject->translate(new NotFilter(new OrFilter()));

        self::assertSame(
            ['NOT (1 = 0)', true],
            [$result?->sql, $result?->isExact],
        );
    }

    public function test_not_value_correlated_sql_negates_the_value_exists(): void
    {
        $result = $this->subject->translate(new NotFilter(
            new EqualityFilter('cn', 'Alice'),
        ));

        self::assertNotNull($result);
        self::assertNotNull($result->correlatedSql);
        self::assertStringContainsString(
            'NOT (',
            $result->correlatedSql,
        );
        self::assertSame(
            1,
            substr_count($result->correlatedSql, 'EXISTS ('),
        );
    }

    public function test_approximate_translates_same_as_equality(): void
    {
        $result = $this->subject->translate(new ApproximateFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            's.value_lower = ?',
            $result->sql,
        );
        self::assertSame(
            ['alice'],
            $result->params,
        );
    }

    #[DataProvider('equalityRoutedAssertionProvider')]
    public function test_approximate_translates_as_equality_does(
        string $attribute,
        string $value,
        ?bool $integerOrdered,
    ): void {
        $context = $this->attributeContext(integerOrdered: $integerOrdered);

        self::assertEquals(
            $this->translateWith(
                new EqualityFilter(
                    $attribute,
                    $value,
                ),
                $context,
            ),
            $this->translateWith(
                new ApproximateFilter(
                    $attribute,
                    $value,
                ),
                $context,
            ),
        );
    }

    /**
     * @return array<string, array{string, string, ?bool}>
     */
    public static function equalityRoutedAssertionProvider(): array
    {
        return [
            'a linked attribute' => [
                'member',
                'CN=Alice,DC=foo,DC=bar',
                null,
            ],
            'a back-link' => [
                'memberOf',
                'cn=admins,dc=foo,dc=bar',
                null,
            ],
            'a computed attribute' => [
                'hasSubordinates',
                'TRUE',
                null,
            ],
            'an object identifier' => [
                'objectClass',
                'person',
                null,
            ],
            'an integer' => [
                'uidNumber',
                '042',
                true,
            ],
        ];
    }

    public function test_approximate_with_ascii_value_is_exact(): void
    {
        $result = $this->subject->translate(new ApproximateFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_approximate_with_non_ascii_value_is_inexact(): void
    {
        $result = $this->subject->translate(new ApproximateFilter(
            'cn',
            'Café',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_equality_with_ascii_value_is_exact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_equality_with_non_ascii_value_is_inexact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'Café',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_equality_with_long_value_is_inexact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            str_repeat('a', 256),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    #[DataProvider('indexLimitLengthProvider')]
    public function test_equality_is_exact_only_below_the_index_limit(
        int $length,
        bool $exact,
    ): void {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            str_repeat('a', $length),
        ));

        self::assertSame(
            $exact,
            $result?->isExact,
        );
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function indexLimitLengthProvider(): iterable
    {
        yield 'two short of the limit' => [253, true];
        yield 'one short of the limit' => [254, false];
        yield 'at the limit' => [255, false];
    }

    public function test_equality_on_a_dn_valued_attribute_is_exact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'member',
            'cn=Alice,dc=example,dc=com',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_equality_on_an_octet_string_attribute_is_inexact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'userPassword',
            'secret',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_equality_on_a_generalized_time_attribute_is_inexact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'createTimestamp',
            '20260916000000Z',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_equality_on_unique_member_matches_the_linked_name_and_its_uid(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'uniqueMember',
            "CN=Alice,DC=example,DC=com#'0101'B",
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            't.lc_dn = ? AND l.target_uid = ?',
            $result->sql,
        );
        self::assertSame(
            ['cn=alice,dc=example,dc=com', '#0101'],
            $result->params,
        );
    }

    public function test_equality_value_is_lowercased_and_truncated(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            str_repeat('A', 300),
        ));

        self::assertNotNull($result);
        self::assertSame(
            [str_repeat('a', 255)],
            $result->params,
        );
    }

    public function test_an_attribute_the_schema_does_not_define_can_never_match(): void
    {
        $result = $this->translateWith(
            new EqualityFilter('shoeSize', '12'),
            $this->attributeContext(support: AttributeFilterSupport::NeverMatches),
        );

        self::assertNotNull($result);
        self::assertSame(
            [
                '1 = 0',
                '1 = 0',
            ],
            [
                $result->sql,
                $result->correlatedSql,
            ],
        );
        // Undefined only behaves like false until a negation is layered over it, so the evaluator must still run.
        self::assertFalse($result->isExact);
    }

    public function test_an_attribute_outside_the_schema_is_answered_by_its_octets_outside_strict(): void
    {
        $schema = SchemaResource::Core->load();
        $lenient = new AttributeContext(
            $schema,
            new AttributeSyntaxResolver($schema),
            new UndefinedAttributeTypes(
                $schema,
                SchemaValidationMode::Lenient,
            ),
        );

        $equality = $this->translateWith(
            new EqualityFilter(
                'shoeSize',
                'Nine',
            ),
            $lenient,
        );
        $ordering = $this->translateWith(
            new GreaterThanOrEqualFilter(
                'shoeSize',
                'Nine',
            ),
            $lenient,
        );

        self::assertSame(
            [
                [true, ['Nine'], false],
                '1 = 0',
            ],
            [
                [
                    str_contains(
                        (string) $equality?->sql,
                        "s.attr_name_lower = 'shoesize'",
                    ),
                    $equality?->params,
                    $equality?->isExact,
                ],
                $ordering?->sql,
            ],
        );
    }

    public function test_an_and_holding_a_part_that_matches_nothing_matches_nothing(): void
    {
        $undefined = $this->subject->translate(new AndFilter(
            new EqualityFilter(
                'cn',
                'alice',
            ),
            new EqualityFilter(
                'cn;',
                'x',
            ),
        ));
        $false = $this->subject->translate(new AndFilter(
            new EqualityFilter(
                'cn',
                'alice',
            ),
            new OrFilter(),
        ));

        self::assertSame(
            [
                ['1 = 0', false],
                ['1 = 0', true],
            ],
            [
                [$undefined?->sql, $undefined?->isExact],
                [$false?->sql, $false?->isExact],
            ],
        );
    }

    public function test_negating_an_attribute_the_schema_does_not_define_is_untranslatable(): void
    {
        $result = $this->translateWith(
            new NotFilter(new EqualityFilter('shoeSize', '12')),
            $this->attributeContext(support: AttributeFilterSupport::NeverMatches),
        );

        self::assertNull($result);
    }

    public function test_an_assertion_value_the_syntax_rejects_selects_nothing_and_stays_inexact(): void
    {
        $result = $this->translateWith(
            new EqualityFilter('uidNumber', 'abc'),
            $this->attributeContext(assertionConforms: false),
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            '1 = 0',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    public function test_a_negated_assertion_the_syntax_rejects_is_untranslatable(): void
    {
        $result = $this->translateWith(
            new NotFilter(new EqualityFilter('uidNumber', 'abc')),
            $this->attributeContext(assertionConforms: false),
        );

        self::assertNull($result);
    }

    public function test_a_substring_filter_is_not_subject_to_the_assertion_syntax_check(): void
    {
        $result = $this->translateWith(
            new SubstringFilter('uidNumber', '1'),
            $this->attributeContext(assertionConforms: false),
        );

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            '1 = 0',
            $result->sql,
        );
    }

    public function test_a_substring_on_a_type_with_no_substring_rule_selects_nothing(): void
    {
        $result = $this->translateWith(
            new SubstringFilter('uidNumber', '1'),
            $this->attributeContext(hasSubstringRule: false),
        );

        self::assertNotNull($result);
        self::assertSame(
            '1 = 0',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    public function test_an_attribute_with_subtypes_is_left_to_the_evaluator(): void
    {
        $result = $this->translateWith(
            new EqualityFilter('name', 'alice'),
            $this->attributeContext(support: AttributeFilterSupport::NeedsEvaluator),
        );

        self::assertNull($result);
    }

    public function test_gte_emits_numeric_cast_for_integer_ordered_attribute(): void
    {
        $result = $this->translateWith(
            new GreaterThanOrEqualFilter('uidNumber', '30'),
            $this->attributeContext(integerOrdered: true),
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            'CAST(s.value_lower AS INTEGER) >= CAST(? AS INTEGER)',
            $result->sql,
        );
        self::assertTrue($result->isExact);
        self::assertSame(
            ['30'],
            $result->params,
        );
    }

    #[DataProvider('integerCastRangeProvider')]
    public function test_an_integer_ordering_is_exact_only_inside_the_cast_range(
        FilterInterface $filter,
        bool $isExact,
    ): void {
        self::assertSame(
            $isExact,
            $this->translateWith(
                $filter,
                $this->attributeContext(integerOrdered: true),
            )?->isExact,
        );
    }

    /**
     * @return Generator<string, array{FilterInterface, bool}>
     */
    public static function integerCastRangeProvider(): Generator
    {
        yield 'just inside the maximum' => [
            new GreaterThanOrEqualFilter(
                'uidNumber',
                '9223372036854775806',
            ),
            true,
        ];
        yield 'just inside the minimum' => [
            new LessThanOrEqualFilter(
                'uidNumber',
                '-9223372036854775806',
            ),
            true,
        ];
        yield 'the maximum, where the cast saturates' => [
            new GreaterThanOrEqualFilter(
                'uidNumber',
                '9223372036854775807',
            ),
            false,
        ];
        yield 'past the maximum' => [
            new GreaterThanOrEqualFilter(
                'uidNumber',
                '99999999999999999999',
            ),
            false,
        ];
        yield 'past the minimum' => [
            new LessThanOrEqualFilter(
                'uidNumber',
                '-9223372036854775809',
            ),
            false,
        ];
    }

    public function test_gte_emits_lexical_comparison_for_non_integer_attribute(): void
    {
        $result = $this->translateWith(
            new GreaterThanOrEqualFilter('cn', '30'),
            $this->attributeContext(integerOrdered: false),
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            's.value_lower >= ?',
            $result->sql,
        );
    }

    public function test_gte_with_digit_value_is_inexact(): void
    {
        // A digit-shaped assertion against a lexically ordered type stays inexact, so a numeric reading cannot diverge.
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            '100',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_gte_with_ascii_non_digit_value_is_exact(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_gte_with_non_ascii_value_is_inexact(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            'Smíth',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_lte_emits_numeric_cast_for_integer_ordered_attribute(): void
    {
        $result = $this->translateWith(
            new LessThanOrEqualFilter('uidNumber', '50'),
            $this->attributeContext(integerOrdered: true),
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            'CAST(s.value_lower AS INTEGER) <= CAST(? AS INTEGER)',
            $result->sql,
        );
        self::assertSame(
            ['50'],
            $result->params,
        );
    }

    public function test_lte_is_always_inexact(): void
    {
        $result = $this->subject->translate(new LessThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_attribute_with_option_strips_option(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'userCertificate;binary',
            'x',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'usercertificate'",
            $result->sql,
        );
        self::assertStringNotContainsString(
            ';binary',
            $result->sql,
        );
    }

    public function test_attribute_with_multiple_options_strips_all_options(): void
    {
        $result = $this->subject->translate(new PresentFilter('cn;lang-en;binary'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertStringNotContainsString(
            ';',
            $result->sql,
        );
    }

    public function test_option_bearing_equality_filter_is_inexact(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn;lang-en',
            'x',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_option_bearing_present_filter_is_inexact(): void
    {
        $result = $this->subject->translate(new PresentFilter('cn;lang-en'));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_numericoid_attribute_translates(): void
    {
        $result = $this->subject->translate(new PresentFilter('2.5.4.3'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = '2.5.4.3'",
            $result->sql,
        );
    }

    public function test_numericoid_equality_translates(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            '2.5.4.3',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = '2.5.4.3'",
            $result->sql,
        );
        self::assertSame(
            ['alice'],
            $result->params,
        );
    }

    #[DataProvider('provideInvalidAttributeDescriptions')]
    public function test_an_invalid_attribute_description_selects_nothing_without_reaching_the_sql(
        string $attribute,
    ): void {
        $result = $this->subject->translate(new EqualityFilter(
            $attribute,
            'x',
        ));

        self::assertNotNull($result);
        self::assertSame(
            '1 = 0',
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
        self::assertFalse($result->isExact);
    }

    public function test_an_or_still_selects_through_a_branch_beside_an_invalid_attribute_description(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'alice',
            ),
            new EqualityFilter(
                'cn;',
                'x',
            ),
        ));

        self::assertSame(
            [
                "s.attr_name_lower = 'cn' AND s.value_lower = ?",
                ['alice'],
                false,
            ],
            [
                $result?->sidecarCondition,
                $result?->params,
                $result?->isExact,
            ],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideInvalidAttributeDescriptions(): array
    {
        return [
            'empty string'              => [''],
            'starts with digit'         => ['2cn'],
            'starts with hyphen'        => ['-cn'],
            'contains space'            => ['cn name'],
            'contains at-sign'          => ['cn@dc'],
            'contains equals'           => ['cn=value'],
            'contains single quote'     => ["cn'"],
            'sql injection'             => ["cn'; DROP TABLE entries--"],
            'null byte'                 => ["cn\0bad"],
            'trailing newline'          => ["cn\n"],
            'newline after an option'   => ["cn;binary\n"],
            'newline after a numericoid' => ["2.5.4.3\n"],
            'non-ascii unicode'         => ['ñame'],
            'trailing semicolon'        => ['cn;'],
            'double semicolon'          => ['cn;;lang'],
            'option with special chars' => ['cn;lang@en'],
        ];
    }

    public function test_substring_with_no_components_returns_null(): void
    {
        $result = $this->subject->translate(new SubstringFilter('cn'));

        self::assertNull($result);
    }

    public function test_substring_starts_with_only_emits_a_seekable_prefix_range(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'Al',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            's.value_lower >= ? AND s.value_lower < ?',
            $result->sql,
        );
        self::assertStringNotContainsString(
            'LIKE',
            $result->sql,
        );
        self::assertSame(
            [
                'al',
                'am',
            ],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_contains_uses_the_substring_index_when_present(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $result = $translator->translate(new SubstringFilter(
            'cn',
            null,
            null,
            'smith',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'entry_attribute_trigrams',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    public function test_contains_asks_the_substring_index_for_the_fragment_as_the_rule_prepares_it(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $result = $translator->translate(new SubstringFilter(
            'cn',
            null,
            null,
            'Straße',
        ));

        self::assertNotNull($result);
        self::assertSame(
            ['cn', 'str', 'tra', 'ras', 'ass', 'sse', 'cn', "\x01"],
            $result->params,
        );
    }

    public function test_suffix_uses_the_substring_index_when_present(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $result = $translator->translate(new SubstringFilter(
            'cn',
            null,
            'ith',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'entry_attribute_trigrams',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    public function test_contains_falls_back_to_presence_without_a_substring_index(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            null,
            null,
            'smith',
        ));

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            'entry_attribute_trigrams',
            $result->sql,
        );
    }

    public function test_prefix_ignores_the_substring_index(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $result = $translator->translate(new SubstringFilter(
            'cn',
            'smi',
        ));

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            'entry_attribute_trigrams',
            $result->sql,
        );
        self::assertTrue($result->isExact);
    }

    public function test_substring_ends_with_only_falls_back_to_presence_inexact(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            null,
            'ce',
        ));

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            'LIKE',
            $result->sql,
        );
        self::assertFalse($result->isExact);
        self::assertSame(
            [],
            $result->params,
        );
    }

    public function test_substring_single_contains_falls_back_to_presence_inexact(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            null,
            null,
            'lic',
        ));

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            'LIKE',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    public function test_substring_with_all_fragments_uses_prefix_only(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'A',
            'e',
            'lic',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            's.value_lower >= ? AND s.value_lower < ?',
            $result->sql,
        );
        self::assertSame(
            [
                'a',
                'b',
            ],
            $result->params,
        );
        self::assertFalse($result->isExact);
    }

    public function test_substring_prefix_binds_like_wildcards_literally(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'al%ice',
        ));

        self::assertNotNull($result);
        self::assertSame(
            [
                'al%ice',
                'al%icf',
            ],
            $result->params,
        );
    }

    public function test_substring_prefix_range_ends_within_a_multibyte_character(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'Zoë',
        ));

        self::assertNotNull($result);
        self::assertSame(
            [
                'zoë',
                'zoì',
            ],
            $result->params,
        );
        self::assertFalse($result->isExact);
    }

    public function test_and_of_translatable_is_exact(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new PresentFilter('cn'),
            new EqualityFilter(
                'sn',
                'person',
            ),
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            ' AND ',
            $result->sql,
        );
        self::assertSame(
            ['person'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_and_partial_translatable_is_inexact(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new PresentFilter('cn'),
            new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            [],
            $result->params,
        );
    }

    public function test_and_with_no_translatable_children_returns_null(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            ),
        ));

        self::assertNull($result);
    }

    public function test_or_of_translatable_is_exact(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new PresentFilter('cn'),
            new EqualityFilter(
                'sn',
                'person',
            ),
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            ' OR ',
            $result->sql,
        );
        self::assertTrue($result->isExact);
    }

    public function test_or_with_one_untranslatable_child_returns_null(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new PresentFilter('cn'),
            new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            ),
        ));

        self::assertNull($result);
    }

    public function test_or_with_inexact_child_is_inexact(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new AndFilter(
                new PresentFilter('cn'),
                new MatchingRuleFilter(
                    '1.2.840.113556.1.4.803',
                    'memberOf',
                    '2',
                ),
            ),
            new EqualityFilter(
                'sn',
                'Smith',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_an_or_of_equalities_on_one_attribute_is_a_single_value_list(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'cn',
                'Bob',
            ),
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            ['alice', 'bob'],
            $result->params,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower IN (?, ?)",
            $result->sidecarCondition,
        );
    }

    public function test_an_or_merges_equalities_per_attribute_beside_its_other_children(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'sn',
                'Smith',
            ),
            new PresentFilter('mail'),
            new EqualityFilter(
                'cn',
                'Bob',
            ),
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            3,
            substr_count(
                $result->sql,
                'entry_id IN (',
            ),
        );
        self::assertSame(
            ['alice', 'bob', 'smith'],
            $result->params,
        );
        self::assertStringContainsString(
            's.value_lower IN (?, ?)',
            $result->sql,
        );
    }

    public function test_a_nested_or_merges_into_the_value_list_of_its_parent(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new OrFilter(
                new EqualityFilter(
                    'cn',
                    'Alice',
                ),
                new EqualityFilter(
                    'cn',
                    'Bob',
                ),
            ),
            new EqualityFilter(
                'cn',
                'Carol',
            ),
        ));

        self::assertNotNull($result);
        self::assertSame(
            ['alice', 'bob', 'carol'],
            $result->params,
        );
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower IN (?, ?, ?)",
            $result->sidecarCondition,
        );
    }

    public function test_an_inexact_equality_leaves_its_merged_value_list_inexact(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'cn',
                str_repeat(
                    'b',
                    300,
                ),
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            1,
            substr_count(
                $result->sql,
                'entry_id IN (',
            ),
        );
    }

    public function test_an_or_of_a_thousand_items_that_do_not_merge_is_translated_whole(): void
    {
        $result = $this->subject->translate(new OrFilter(...self::presences(1000)));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            1000,
            substr_count(
                $result->sql,
                'entry_id IN (',
            ),
        );
    }

    public function test_an_and_of_a_thousand_negations_is_translated_exactly(): void
    {
        $result = $this->subject->translate(new AndFilter(...array_map(
            static fn(EqualityFilter $item): NotFilter => new NotFilter($item),
            self::equalities(
                1000,
                'uid',
            ),
        )));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertCount(
            1000,
            $result->params,
        );
    }

    public function test_an_and_of_negations_alone_past_the_leaf_budget_is_checked_by_its_sets(): void
    {
        $result = $this->subject->translate(new AndFilter(...array_map(
            static fn(PresentFilter $item): NotFilter => new NotFilter($item),
            self::presences(100),
        )));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertNull($result->correlatedSql);
    }

    public function test_an_and_past_the_leaf_budget_keeps_64_leaves_and_leaves_the_rest_to_the_evaluator(): void
    {
        $result = $this->subject->translate(new AndFilter(...self::presences(100)));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertNotNull($result->correlatedSql);
        self::assertSame(
            64,
            $result->shape->leafCount(),
        );
    }

    public function test_an_and_past_the_leaf_budget_keeps_a_late_value_match_ahead_of_presences(): void
    {
        $result = $this->subject->translate(new AndFilter(
            ...self::presences(100),
            ...[
                new EqualityFilter(
                    'uid',
                    'u5',
                ),
            ],
        ));

        self::assertNotNull($result);
        self::assertSame(
            [
                64,
                ['u5'],
            ],
            [
                $result->shape->leafCount(),
                $result->params,
            ],
        );
    }

    public function test_an_and_past_the_leaf_budget_keeps_a_late_linked_value_match_ahead_of_ranges(): void
    {
        $result = $this->subject->translate(new AndFilter(
            ...array_map(
                static fn(int $i): GreaterThanOrEqualFilter => new GreaterThanOrEqualFilter(
                    'cn',
                    "a{$i}",
                ),
                range(
                    1,
                    100,
                ),
            ),
            ...[
                new EqualityFilter(
                    'member',
                    'CN=Alice,DC=foo,DC=bar',
                ),
            ],
        ));

        self::assertNotNull($result);
        self::assertSame(
            [
                64,
                true,
            ],
            [
                $result->shape->leafCount(),
                in_array(
                    'cn=alice,dc=foo,dc=bar',
                    $result->params,
                    true,
                ),
            ],
        );
    }

    public function test_an_and_nested_in_an_and_has_its_arms_weighed_with_the_outer_ones(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new PresentFilter('objectClass'),
            new AndFilter(
                ...self::presences(100),
                ...[
                    new EqualityFilter(
                        'uid',
                        'u5',
                    ),
                ],
            ),
        ));

        self::assertNotNull($result);
        self::assertSame(
            [
                false,
                64,
                ['u5'],
            ],
            [
                $result->isExact,
                $result->shape->leafCount(),
                $result->params,
            ],
        );
    }

    public function test_an_and_holding_only_an_or_past_the_leaf_budget_stays_exact(): void
    {
        $result = $this->subject->translate(new AndFilter(new OrFilter(...self::presences(100))));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertNull($result->correlatedSql);
    }

    public function test_a_part_matching_nothing_past_the_leaf_budget_still_matches_nothing(): void
    {
        $result = $this->subject->translate(new AndFilter(
            ...self::presences(100),
            ...[new OrFilter()],
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            '1 = 0',
            $result->sql,
        );
    }

    public function test_repeated_presences_past_the_leaf_budget_stay_exact(): void
    {
        $result = $this->subject->translate(new AndFilter(...array_map(
            static fn(int $i): PresentFilter => new PresentFilter('cn'),
            range(
                1,
                100,
            ),
        )));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_an_or_past_the_leaf_budget_stays_exact_and_is_checked_by_its_sets(): void
    {
        $result = $this->subject->translate(new OrFilter(...self::presences(100)));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertNull($result->correlatedSql);
    }

    public function test_an_or_of_many_values_of_one_attribute_is_one_leaf_checked_per_row(): void
    {
        $result = $this->subject->translate(new OrFilter(...self::equalities(500)));

        self::assertNotNull($result);
        self::assertSame(
            1,
            $result->shape->leafCount(),
        );
        self::assertNotNull($result->correlatedSql);
    }

    public function test_a_negated_and_past_the_leaf_budget_keeps_every_part_and_is_checked_by_its_sets(): void
    {
        $result = $this->subject->translate(new NotFilter(new AndFilter(...self::presences(100))));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertNull($result->correlatedSql);
        self::assertSame(
            100,
            $result->shape->leafCount(),
        );
    }

    public function test_an_or_holding_an_and_trimmed_to_the_budget_is_inexact(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new AndFilter(...self::presences(100)),
            new EqualityFilter(
                'uid',
                'u5',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_not_present_emits_plain_not(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new PresentFilter('cn')),
        );

        self::assertNotNull($result);
        self::assertStringStartsWith(
            'NOT (entry_id IN (',
            $result->sql,
        );
        self::assertTrue($result->isExact);
    }

    public function test_not_equality_emits_plain_not_for_the_evaluator_to_refine(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new EqualityFilter(
                'cn',
                'Alice',
            )),
        );

        self::assertNotNull($result);
        self::assertStringStartsWith(
            'NOT (',
            $result->sql,
        );
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertSame(
            ['alice'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_not_equality_with_non_ascii_value_is_untranslatable(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new EqualityFilter(
                'cn',
                'Café',
            )),
        );

        self::assertNull($result);
    }

    public function test_not_composite_inner_is_untranslatable_when_a_leaf_is_inexact(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new AndFilter(
                new PresentFilter('cn'),
                new MatchingRuleFilter(
                    '1.2.840.113556.1.4.803',
                    'memberOf',
                    '2',
                ),
            )),
        );

        self::assertNull($result);
    }

    public function test_not_with_untranslatable_child_returns_null(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            )),
        );

        self::assertNull($result);
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function inexactFilterProvider(): iterable
    {
        yield 'option-bearing equality' => [new EqualityFilter('cn;lang-en', 'alice')];
        yield 'non-ascii equality' => [new EqualityFilter('cn', 'Café')];
        yield 'option-bearing oid spellings' => [new EqualityFilter('objectClass;x-option', 'top')];
        yield 'option-bearing presence' => [new PresentFilter('cn;lang-en')];
        yield 'contains with no substring index' => [(new SubstringFilter('cn'))->setContains('zzz')];
    }

    /**
     * A superset stands in for the item, and its complement is a subset no later evaluation can widen back.
     */
    #[DataProvider('inexactFilterProvider')]
    public function test_a_negated_inexact_item_is_untranslatable(FilterInterface $filter): void
    {
        self::assertFalse($this->subject->translate($filter)?->isExact);
        self::assertNull($this->subject->translate(new NotFilter($filter)));
    }

    public function test_equality_on_an_object_identifier_is_exact_however_it_is_spelled(): void
    {
        foreach (['top', 'TOP', '2.5.6.0'] as $value) {
            $result = $this->subject->translate(new EqualityFilter(
                'objectClass',
                $value,
            ));

            self::assertTrue(
                $result?->isExact,
                $value,
            );
        }
    }

    public function test_a_negated_object_identifier_equality_is_translatable(): void
    {
        $result = $this->subject->translate(new NotFilter(new EqualityFilter(
            'objectClass',
            'top',
        )));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_matching_rule_filter_always_returns_null(): void
    {
        $result = $this->subject->translate(
            new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            ),
        );

        self::assertNull($result);
    }

    public function test_and_params_are_merged_in_order(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'sn',
                'person',
            ),
        ));

        self::assertNotNull($result);
        self::assertSame(
            ['alice', 'person'],
            $result->params,
        );
    }

    public function test_equality_exposes_a_sidecar_condition(): void
    {
        $result = $this->subject->translate(new EqualityFilter('cn', 'alice'));

        self::assertNotNull($result);
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            $result->sidecarCondition,
        );
    }

    public function test_an_equality_on_one_value_exposes_one_seek(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'alice',
        ));

        self::assertSame(
            [["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['alice']]],
            self::seeksOf($result),
        );
    }

    public function test_an_object_class_equality_exposes_one_seek_per_spelling(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'objectClass',
            'person',
        ));

        self::assertSame(
            [
                ["s.attr_name_lower = 'objectclass' AND s.value_lower = ?", ['2.5.6.6']],
                ["s.attr_name_lower = 'objectclass' AND s.value_lower = ?", ['person']],
            ],
            self::seeksOf($result),
        );
    }

    public function test_an_or_of_equalities_on_one_attribute_exposes_one_seek_per_value(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'alice',
            ),
            new EqualityFilter(
                'cn',
                'bob',
            ),
        ));

        self::assertSame(
            [
                ["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['alice']],
                ["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['bob']],
            ],
            self::seeksOf($result),
        );
    }

    public function test_presence_and_ranges_expose_no_seek(): void
    {
        $present = $this->subject->translate(new PresentFilter('cn'));
        $range = $this->subject->translate(new GreaterThanOrEqualFilter(
            'cn',
            'a',
        ));

        self::assertSame(
            [[], []],
            [
                self::seeksOf($present),
                self::seeksOf($range),
            ],
        );
    }

    public function test_present_exposes_a_value_less_sidecar_condition(): void
    {
        $result = $this->subject->translate(new PresentFilter('cn'));

        self::assertNotNull($result);
        self::assertSame(
            "s.attr_name_lower = 'cn'",
            $result->sidecarCondition,
        );
    }

    public function test_prefix_substring_exposes_a_sidecar_condition(): void
    {
        $result = $this->subject->translate((new SubstringFilter('cn'))->setStartsWith('al'));

        self::assertNotNull($result);
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower >= ? AND s.value_lower < ?",
            $result->sidecarCondition,
        );
    }

    public function test_gte_exposes_a_sidecar_condition(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter('cn', 'a'));

        self::assertNotNull($result);
        self::assertSame(
            "s.attr_name_lower = 'cn' AND s.value_lower >= ?",
            $result->sidecarCondition,
        );
    }

    public function test_composed_and_leaves_the_sidecar_condition_null(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new EqualityFilter('cn', 'alice'),
            new EqualityFilter('sn', 'smith'),
        ));

        self::assertNotNull($result);
        self::assertNull($result->sidecarCondition);
    }

    public function test_negation_leaves_the_sidecar_condition_null(): void
    {
        $result = $this->subject->translate(new NotFilter(new EqualityFilter('cn', 'alice')));

        self::assertNotNull($result);
        self::assertNull($result->sidecarCondition);
    }

    public function test_indexed_substring_leaves_the_sidecar_condition_null(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $result = $translator->translate((new SubstringFilter('cn'))->setContains('smith'));

        self::assertNotNull($result);
        self::assertNull($result->sidecarCondition);
    }

    public function test_composed_and_exposes_each_childs_leaf_as_a_driver(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new EqualityFilter('sn', 'person'),
            new EqualityFilter('cn', 'alice'),
        ));

        self::assertSame(
            [
                [["s.attr_name_lower = 'sn' AND s.value_lower = ?", ['person']]],
                [["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['alice']]],
            ],
            self::driversOf($result),
        );
    }

    public function test_nested_and_flattens_its_drivers(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new AndFilter(
                new EqualityFilter('a', '1'),
                new EqualityFilter('b', '2'),
            ),
            new EqualityFilter('c', '3'),
        ));

        self::assertCount(
            3,
            self::driversOf($result),
        );
    }

    public function test_an_or_in_a_nested_and_drives_with_the_leaves_of_the_ors_inside_it(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new AndFilter(
                new EqualityFilter(
                    'sn',
                    'person',
                ),
                new OrFilter(
                    new EqualityFilter(
                        'uid',
                        'alice',
                    ),
                    new OrFilter(
                        new EqualityFilter(
                            'mail',
                            'alice@example.com',
                        ),
                        new EqualityFilter(
                            'cn',
                            'alice',
                        ),
                    ),
                ),
            ),
        ));

        self::assertSame(
            [
                [["s.attr_name_lower = 'sn' AND s.value_lower = ?", ['person']]],
                [
                    ["s.attr_name_lower = 'mail' AND s.value_lower = ?", ['alice@example.com']],
                    ["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['alice']],
                    ["s.attr_name_lower = 'uid' AND s.value_lower = ?", ['alice']],
                ],
            ],
            self::driversOf($result),
        );
    }

    public function test_an_or_holding_more_than_leaves_is_no_driver(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new EqualityFilter(
                'sn',
                'person',
            ),
            new OrFilter(
                new EqualityFilter(
                    'uid',
                    'alice',
                ),
                new AndFilter(
                    new EqualityFilter(
                        'mail',
                        'alice@example.com',
                    ),
                    new EqualityFilter(
                        'cn',
                        'alice',
                    ),
                ),
            ),
        ));

        self::assertSame(
            [[["s.attr_name_lower = 'sn' AND s.value_lower = ?", ['person']]]],
            self::driversOf($result),
        );
    }

    public function test_or_exposes_no_drivers(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter('cn', 'a'),
            new EqualityFilter('cn', 'b'),
        ));

        self::assertSame(
            [],
            self::driversOf($result),
        );
    }

    public function test_a_linked_leaf_selects_the_entries_holding_the_asserted_value(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'member',
            'CN=Alice,DC=foo,DC=bar',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'SELECT l.owner_entry_id',
            $result->sql,
        );
        self::assertStringContainsString(
            "l.attr_name_lower = 'member'",
            $result->sql,
        );
        self::assertSame(
            ['cn=alice,dc=foo,dc=bar'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_a_backlink_leaf_selects_the_entries_the_asserted_value_names(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'memberOf',
            'CN=Admins,DC=foo,DC=bar',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'SELECT l.target_entry_id',
            $result->sql,
        );
        // Read from the rows of the attribute it reverses, which is the only place the membership is written.
        self::assertStringContainsString(
            "l.attr_name_lower = 'member'",
            $result->sql,
        );
        self::assertStringContainsString(
            'o.lc_dn = ?',
            $result->sql,
        );
        self::assertSame(
            ['cn=admins,dc=foo,dc=bar'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_a_linked_leaf_correlates_its_owner_with_the_outer_entry(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'member',
            'cn=alice,dc=foo,dc=bar',
        ));

        self::assertNotNull($result?->correlatedSql);
        self::assertStringContainsString(
            'l.owner_entry_id = entries.entry_id',
            $result->correlatedSql,
        );
    }

    public function test_a_backlink_leaf_correlates_on_the_end_it_selects(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'memberOf',
            'cn=admins,dc=foo,dc=bar',
        ));

        self::assertNotNull($result?->correlatedSql);
        self::assertStringContainsString(
            'l.target_entry_id = entries.entry_id',
            $result->correlatedSql,
        );
    }

    public function test_a_backlink_presence_leaf_asks_only_whether_anything_names_the_entry(): void
    {
        $result = $this->subject->translate(new PresentFilter('memberOf'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'SELECT l.target_entry_id',
            $result->sql,
        );
        self::assertStringNotContainsString(
            'JOIN entries',
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
        self::assertNull($result->shape->rows);
    }

    public function test_a_linked_leaf_is_counted_from_the_links_naming_the_asserted_value(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'member',
            'CN=Alice,DC=foo,DC=bar',
        ));

        self::assertSame(
            [
                "SELECT 1 FROM entry_attribute_links l JOIN entries t ON t.entry_id = l.target_entry_id "
                    . "WHERE l.attr_name_lower = 'member' AND t.lc_dn = ?",
                ['cn=alice,dc=foo,dc=bar'],
            ],
            [
                $result?->shape->rows?->select,
                $result?->shape->rows?->params,
            ],
        );
    }

    /**
     * A leaf carrying one keeps the sidecar-only streaming paths from driving off a table holding no rows for it.
     */
    public function test_a_backlink_leaf_carries_no_sidecar_condition(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'memberOf',
            'cn=admins,dc=foo,dc=bar',
        ));

        self::assertNull($result?->sidecarCondition);
    }

    /**
     * Settled by the syntax gate above the leaf, so the link table is never consulted for a value no DN could equal.
     */
    public function test_a_backlink_asserted_against_something_that_is_not_a_dn_matches_nothing(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'memberOf',
                'not a dn',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertSame(
            '1 = 0',
            $result->sql,
        );
        self::assertFalse($result->isExact);
    }

    #[DataProvider('uidAssertionProvider')]
    public function test_a_linked_leaf_whose_values_carry_a_uid_matches_the_uid_too(
        string $value,
        string $uid,
    ): void {
        $schema = UidLinkSchema::load();
        $result = Container::forServer(
            $this->options,
            [
                AttributeContextInterface::class => $this->attributeContext(),
                AttributeIndexForms::class => new AttributeIndexForms(
                    $schema,
                    new EqualityComparatorResolver($schema),
                ),
                LinkedAttributes::class => new LinkedAttributes($schema),
            ],
        )->get(FilterTranslatorInterface::class)->translate(new EqualityFilter(
            UidLinkSchema::ATTRIBUTE,
            $value,
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            't.lc_dn = ? AND l.target_uid = ?',
            $result->sql,
        );
        self::assertSame(
            ['cn=alice,dc=foo,dc=bar', $uid],
            $result->params,
        );
    }

    /**
     * @return Generator<string, array{string, string}>
     */
    public static function uidAssertionProvider(): Generator
    {
        yield 'a uid' => [
            "CN=Alice,DC=foo,DC=bar#'0101'B",
            '#0101',
        ];
        yield 'an empty uid' => [
            "CN=Alice,DC=foo,DC=bar#''B",
            '#',
        ];
        yield 'no uid' => [
            'CN=Alice,DC=foo,DC=bar',
            '',
        ];
    }

    public function test_a_translation_within_a_naming_context_scopes_each_value_set(): void
    {
        $result = $this->subject->translate(
            new OrFilter(
                new EqualityFilter(
                    'cn',
                    'Alice',
                ),
                new PresentFilter('sn'),
            ),
            7,
        );

        self::assertSame(
            [
                2,
                7,
            ],
            [
                substr_count(
                    $result->sql ?? '',
                    's.naming_context_id = 7 AND',
                ),
                $result?->namingContextId,
            ],
        );
    }

    public function test_a_translation_within_a_naming_context_keeps_its_leaf_forms_and_params(): void
    {
        $filter = new EqualityFilter(
            'cn',
            'Alice',
        );
        $scoped = $this->subject->translate(
            $filter,
            7,
        );
        $unscoped = $this->subject->translate($filter);

        self::assertNotNull($unscoped);
        self::assertEquals(
            [
                $unscoped->params,
                $unscoped->sidecarCondition,
                $unscoped->correlatedSql,
                $unscoped->sidecarSeeks,
            ],
            [
                $scoped?->params,
                $scoped?->sidecarCondition,
                $scoped?->correlatedSql,
                $scoped?->sidecarSeeks,
            ],
        );
    }

    public function test_a_translation_within_a_naming_context_leaves_a_link_set_unscoped(): void
    {
        $sql = $this->subject->translate(
            new EqualityFilter(
                'member',
                'cn=Alice,dc=example,dc=com',
            ),
            7,
        )->sql ?? '';

        self::assertSame(
            [
                true,
                false,
            ],
            [
                str_contains(
                    $sql,
                    'entry_attribute_links',
                ),
                str_contains(
                    $sql,
                    'naming_context_id',
                ),
            ],
        );
    }

    #[DataProvider('substringIndexProvider')]
    public function test_a_translation_within_a_naming_context_hands_the_substring_index_its_id(
        SubstringIndexInterface $index,
    ): void {
        $translator = $this->translator(
            $this->attributeContext(),
            $index,
        );

        self::assertSame(
            $index->buildSubstringPredicate(
                'cn',
                ['smith'],
                7,
            )?->sql,
            $translator->translate(
                new SubstringFilter(
                    'cn',
                    null,
                    null,
                    'smith',
                ),
                7,
            )?->sql,
        );
    }

    public function test_a_translator_scoped_once_translates_unscoped_afterwards(): void
    {
        $this->subject->translate(
            new PresentFilter('cn'),
            7,
        );

        $result = $this->subject->translate(new PresentFilter('cn'));

        self::assertNotNull($result);
        self::assertEquals(
            $this->translateWith(
                new PresentFilter('cn'),
                $this->attributeContext(),
            ),
            $result,
        );
    }

    public function test_list_equality_binds_the_per_line_key_for_registered_address(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'registeredAddress',
                '1 Main St $ Springfield',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            ['1 main st$springfield'],
            $result->params,
        );
    }

    public function test_list_prefix_substring_escapes_dollars_and_stays_inexact(): void
    {
        $result = $this->translateWith(
            new SubstringFilter(
                'registeredAddress',
                '$1,000',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            '\241,000',
            $result->params[0],
        );
    }

    public function test_scoped_or_of_equalities_scopes_the_merged_value_list(): void
    {
        $result = $this->subject->translate(
            new OrFilter(
                new EqualityFilter(
                    'cn',
                    'Alice',
                ),
                new EqualityFilter(
                    'cn',
                    'Bob',
                ),
            ),
            7,
        );

        self::assertNotNull($result);
        self::assertSame(
            7,
            $result->namingContextId,
        );
        self::assertStringContainsString(
            "WHERE s.naming_context_id = 7 AND s.attr_name_lower = 'cn' AND s.value_lower IN (?, ?)",
            $result->sql,
        );
        self::assertSame(
            ['alice', 'bob'],
            $result->params,
        );
    }

    /**
     * @return Generator<string, array{SubstringIndexInterface}>
     */
    public static function substringIndexProvider(): Generator
    {
        yield 'trigram' => [
            new TrigramSubstringIndex(['cn']),
        ];
        yield 'fts5' => [
            new Fts5SubstringIndex(['cn']),
        ];
    }

    public function test_or_merges_identical_presence_subqueries(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new SubstringFilter(
                'description',
                null,
                null,
                'alpha',
            ),
            new SubstringFilter(
                'description',
                null,
                null,
                'beta',
            ),
            new SubstringFilter(
                'description',
                null,
                null,
                'gamma',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            1,
            substr_count(
                $result->sql,
                'entry_attribute_values',
            ),
        );
        self::assertNotNull($result->sidecarCondition);
    }

    public function test_and_merges_identical_presence_subqueries(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new SubstringFilter(
                'description',
                null,
                null,
                'alpha',
            ),
            new SubstringFilter(
                'description',
                null,
                null,
                'beta',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            1,
            substr_count(
                $result->sql,
                'entry_attribute_values',
            ),
        );
        self::assertNotNull($result->sidecarCondition);
    }

    public function test_or_merging_exact_and_inexact_presence_stays_inexact_and_refuses_negation(): void
    {
        $or = new OrFilter(
            new PresentFilter('description'),
            new SubstringFilter(
                'description',
                null,
                null,
                'alpha',
            ),
        );
        $result = $this->subject->translate($or);

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            1,
            substr_count(
                $result->sql,
                'entry_attribute_values',
            ),
        );
        self::assertNull($this->subject->translate(new NotFilter($or)));
    }

    public function test_or_deduplicates_identical_equality_values(): void
    {
        $result = $this->subject->translate(new OrFilter(
            new EqualityFilter(
                'cn',
                'Alice',
            ),
            new EqualityFilter(
                'cn',
                'alice',
            ),
        ));

        self::assertNotNull($result);
        self::assertSame(
            ['alice'],
            $result->params,
        );
        self::assertStringContainsString(
            's.value_lower = ?',
            $result->sql,
        );
    }

    public function test_partial_and_holding_a_single_or_keeps_its_drivers(): void
    {
        $result = $this->subject->translate(new AndFilter(
            new OrFilter(
                new EqualityFilter(
                    'cn',
                    'alice',
                ),
                new EqualityFilter(
                    'sn',
                    'smith',
                ),
            ),
            new MatchingRuleFilter(
                '1.2.840.113556.1.4.803',
                'memberOf',
                '2',
            ),
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertSame(
            [[
                ["s.attr_name_lower = 'cn' AND s.value_lower = ?", ['alice']],
                ["s.attr_name_lower = 'sn' AND s.value_lower = ?", ['smith']],
            ]],
            self::driversOf($result),
        );
    }

    public function test_supertype_equality_expands_to_primary_subtypes_without_sidecar_seeks(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'name',
                'Alice',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            ['alice'],
            $result->params,
        );
        self::assertSame(
            [],
            $result->sidecarSeeks,
        );
        self::assertStringContainsString(
            "s.attr_name_lower IN ('name', 'cn', 'sn'",
            $result->sql,
        );
    }

    public function test_supertype_or_equalities_merge_by_expanded_attribute_set(): void
    {
        $result = $this->translateWith(
            new OrFilter(
                new EqualityFilter(
                    'postalAddress',
                    '1 Main St$City',
                ),
                new EqualityFilter(
                    'postalAddress',
                    '2 Oak Ave$Town',
                ),
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertSame(
            1,
            substr_count(
                $result->sql,
                'entry_attribute_values',
            ),
        );
        self::assertSame(
            [
                '1 main st$city',
                '2 oak ave$town',
            ],
            $result->params,
        );
        self::assertStringContainsString(
            "s.attr_name_lower IN ('postaladdress', 'registeredaddress')",
            $result->sql,
        );
    }

    public function test_supertype_prefix_substring_and_ordering_translate_on_the_expanded_set(): void
    {
        $prefix = $this->translateWith(
            new SubstringFilter(
                'name',
                'Ali',
            ),
            $this->schemaContext,
        );
        $gte = $this->translateWith(
            new GreaterThanOrEqualFilter(
                'name',
                'Ali',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($prefix);
        self::assertTrue($prefix->isExact);
        self::assertStringContainsString(
            "s.attr_name_lower IN ('name', 'cn', 'sn'",
            $prefix->sql,
        );
        self::assertNotNull($gte);
        self::assertTrue($gte->isExact);
        self::assertStringContainsString(
            "s.attr_name_lower IN ('name', 'cn', 'sn'",
            $gte->sql,
        );
    }

    public function test_distinguished_name_equality_queries_both_sidecar_and_linked_subtypes(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'distinguishedName',
                'CN=Alice,DC=example,DC=com',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringContainsString(
            "s.attr_name_lower = 'distinguishedname'",
            $result->sql,
        );
        self::assertStringContainsString(
            "l.attr_name_lower IN ('member', 'seealso', 'owner', 'roleoccupant')",
            $result->sql,
        );
        self::assertSame(
            [
                'cn=alice,dc=example,dc=com',
                'cn=alice,dc=example,dc=com',
            ],
            $result->params,
        );
    }

    public function test_option_bearing_distinguished_name_queries_tagged_links_and_is_inexact(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'distinguishedName;lang-en',
                'CN=Alice,DC=example,DC=com',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertStringContainsString(
            "l.attr_name_lower IN ('member', 'seealso', 'owner', 'roleoccupant') AND l.attr_options LIKE ?",
            $result->sql,
        );
        self::assertSame(
            [
                'cn=alice,dc=example,dc=com',
                '%;lang-en;%',
                'cn=alice,dc=example,dc=com',
            ],
            $result->params,
        );
    }

    public function test_option_bearing_linked_equality_matches_each_option_exactly(): void
    {
        $result = $this->translateWith(
            new EqualityFilter(
                'member;X-Foo;lang-EN',
                'CN=Alice,DC=example,DC=com',
            ),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringContainsString(
            "l.attr_name_lower = 'member' AND l.attr_options LIKE ? AND l.attr_options LIKE ? AND t.lc_dn = ?",
            $result->sql,
        );
        self::assertSame(
            [
                '%;x-foo;%',
                '%;lang-en;%',
                'cn=alice,dc=example,dc=com',
            ],
            $result->params,
        );
    }

    public function test_option_bearing_linked_presence_matches_each_option_exactly(): void
    {
        $result = $this->translateWith(
            new PresentFilter('member;lang-en'),
            $this->schemaContext,
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringContainsString(
            "l.attr_name_lower = 'member' AND l.attr_options LIKE ?",
            $result->sql,
        );
        self::assertSame(
            ['%;lang-en;%'],
            $result->params,
        );
    }

    public function test_supertype_with_mismatched_subtype_equality_rule_falls_back_to_evaluator_except_presence(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.10',
            names: ['exactName'],
            equalityOid: MatchingRuleOid::OID_CASE_EXACT_MATCH,
            superTypeOid: 'name',
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new EqualityFilter(
            'name',
            'Alice',
        )));
        self::assertNull($subject->translate(new GreaterThanOrEqualFilter(
            'name',
            'Alice',
        )));
        self::assertNotNull($subject->translate(new PresentFilter('name')));
    }

    public function test_supertype_with_backlink_subtype_includes_backward_link_arm(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.20',
            names: ['dnBacklink'],
            superTypeOid: 'distinguishedName',
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['member']],
        ));
        $subject = $this->translatorForSchema($schema);
        $result = $subject->translate(new EqualityFilter(
            'distinguishedName',
            'cn=admins,dc=example,dc=com',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringContainsString(
            'SELECT l.target_entry_id',
            $result->sql,
        );
        self::assertStringContainsString(
            "l.attr_name_lower = 'member'",
            $result->sql,
        );
    }

    public function test_supertype_with_mismatched_uid_carrying_linked_subtype_falls_back_to_evaluator(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.30',
            names: ['uidMember'],
            equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
            syntaxOid: SyntaxOid::OID_NAME_AND_OPTIONAL_UID,
            superTypeOid: 'distinguishedName',
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new EqualityFilter(
            'distinguishedName',
            'cn=alice,dc=example,dc=com',
        )));
    }

    public function test_non_dn_equality_supertype_with_forward_linked_subtype_falls_back_to_evaluator(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.31',
            names: ['exactRef'],
            equalityOid: MatchingRuleOid::OID_CASE_EXACT_MATCH,
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.32',
            names: ['exactLinkedRef'],
            superTypeOid: 'exactRef',
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new EqualityFilter(
            'exactRef',
            'cn=target,dc=example,dc=com',
        )));
    }

    public function test_non_dn_equality_supertype_with_backlink_subtype_falls_back_to_evaluator(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.33',
            names: ['ciRef'],
            equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.34',
            names: ['ciBacklink'],
            superTypeOid: 'ciRef',
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['member']],
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new EqualityFilter(
            'ciRef',
            'cn=holder,dc=example,dc=com',
        )));
    }

    public function test_integer_supertype_with_non_integer_subtype_falls_back_to_evaluator(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.35',
            names: ['superNum'],
            equalityOid: MatchingRuleOid::OID_INTEGER_MATCH,
            orderingOid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.36',
            names: ['subText'],
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            superTypeOid: 'superNum',
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new GreaterThanOrEqualFilter(
            'superNum',
            '0',
        )));
        self::assertNull($subject->translate(new LessThanOrEqualFilter(
            'superNum',
            '-1',
        )));
        self::assertNull($subject->translate(new EqualityFilter(
            'superNum',
            '0',
        )));
    }

    public function test_integer_supertype_with_integer_subtype_translates_its_ordering_and_equality(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.37',
            names: ['superInt'],
            equalityOid: MatchingRuleOid::OID_INTEGER_MATCH,
            orderingOid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_INTEGER,
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.38',
            names: ['subInt'],
            superTypeOid: 'superInt',
        ));
        $subject = $this->translatorForSchema($schema);
        $result = $subject->translate(new GreaterThanOrEqualFilter(
            'superInt',
            '5',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringContainsString(
            "s.attr_name_lower IN ('superint', 'subint')",
            $result->sql,
        );
        self::assertNotNull($subject->translate(new EqualityFilter(
            'superInt',
            '5',
        )));
    }

    public function test_a_text_attribute_with_integer_ordering_translates_only_its_equality(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.39',
            names: ['strIntOrder'],
            equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            orderingOid: MatchingRuleOid::OID_INTEGER_ORDERING_MATCH,
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));
        $subject = $this->translatorForSchema($schema);

        self::assertNull($subject->translate(new GreaterThanOrEqualFilter(
            'strIntOrder',
            '5',
        )));
        self::assertNull($subject->translate(new LessThanOrEqualFilter(
            'strIntOrder',
            '5',
        )));

        $equality = $subject->translate(new EqualityFilter(
            'strIntOrder',
            'V5',
        ));

        self::assertNotNull($equality);
        self::assertTrue($equality->isExact);
        self::assertContains(
            'v5',
            $equality->params,
        );
    }

    public function test_non_linked_unique_member_supertype_with_uid_linked_subtype_translates_to_sql(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.40',
            names: ['uidSuper'],
            equalityOid: MatchingRuleOid::OID_UNIQUE_MEMBER_MATCH,
            syntaxOid: SyntaxOid::OID_NAME_AND_OPTIONAL_UID,
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.41',
            names: ['uidSub'],
            superTypeOid: 'uidSuper',
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $subject = $this->translatorForSchema($schema);
        $result = $subject->translate(new EqualityFilter(
            'uidSuper',
            "CN=Alice,DC=example,DC=com#'0101'B",
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
        self::assertStringContainsString(
            't.lc_dn = ? AND l.target_uid = ?',
            $result->sql,
        );
    }

    private function translatorForSchema(Schema $schema): FilterTranslatorInterface
    {
        return Container::forServer(
            $this->options,
            [
                AttributeContextInterface::class => new AttributeContext(
                    $schema,
                    new AttributeSyntaxResolver($schema),
                    new UndefinedAttributeTypes(
                        $schema,
                        SchemaValidationMode::Strict,
                    ),
                ),
                AttributeIndexForms::class => new AttributeIndexForms(
                    $schema,
                    new EqualityComparatorResolver($schema),
                ),
                LinkedAttributes::class => new LinkedAttributes($schema),
            ],
        )->get(FilterTranslatorInterface::class);
    }

    /**
     * The context is fixed at construction, so a test wanting different schema answers needs its own translator.
     */
    private function translateWith(
        FilterInterface $filter,
        AttributeContextInterface $context,
    ): ?SqlFilterResult {
        return $this->translator($context)->translate($filter);
    }

    private function translator(
        AttributeContextInterface $context,
        ?SubstringIndexInterface $substringIndex = null,
        ?LinkedAttributes $linked = null,
    ): FilterTranslatorInterface {
        $overrides = [AttributeContextInterface::class => $context];

        if ($substringIndex !== null) {
            $overrides[SubstringIndexInterface::class] = $substringIndex;
        }

        if ($linked !== null) {
            $overrides[LinkedAttributes::class] = $linked;
        }

        return Container::forServer(
            $this->options,
            $overrides,
        )->get(FilterTranslatorInterface::class);
    }

    private function attributeContext(
        ?bool $integerOrdered = null,
        AttributeFilterSupport $support = AttributeFilterSupport::Exact,
        bool $assertionConforms = true,
        bool $hasSubstringRule = true,
    ): AttributeContextInterface {
        $context = $this->createMock(AttributeContextInterface::class);
        $context->method('isIntegerOrdered')->willReturn($integerOrdered);
        $context->method('hasIntegerSyntax')->willReturn($integerOrdered === true);
        $context->method('filterSupport')->willReturn($support);
        $context->method('assertionValueConforms')->willReturn($assertionConforms);
        $context->method('hasSubstringRule')->willReturn($hasSubstringRule);
        // Answered from the schema, since which branch an OID-matched attribute takes is not what these pin.
        $context->method('oidSpellings')->willReturnCallback($this->schemaContext->oidSpellings(...));

        return $context;
    }

    /**
     * @return list<array{string, list<string>}>
     */
    private static function seeksOf(?SqlFilterResult $result): array
    {
        return array_map(
            static fn(SidecarLeaf $seek): array => [
                $seek->condition,
                $seek->params,
            ],
            $result->sidecarSeeks ?? [],
        );
    }

    /**
     * @return list<list<array{string, list<string>}>>
     */
    private static function driversOf(?SqlFilterResult $result): array
    {
        return array_map(
            static fn(array $driver): array => array_map(
                static fn(SidecarLeaf $leaf): array => [
                    $leaf->condition,
                    $leaf->params,
                ],
                $driver,
            ),
            $result?->shape->drivers() ?? [],
        );
    }

    /**
     * @return list<EqualityFilter>
     */
    private static function equalities(
        int $count,
        string $attribute = 'sn',
    ): array {
        return array_map(
            static fn(int $i): EqualityFilter => new EqualityFilter(
                $attribute,
                "v{$i}",
            ),
            range(
                1,
                $count,
            ),
        );
    }

    /**
     * Distinct presence items binding no value, which no OR merges.
     *
     * @return list<PresentFilter>
     */
    private static function presences(int $count): array
    {
        return array_map(
            static fn(int $i): PresentFilter => new PresentFilter("attr{$i}"),
            range(
                1,
                $count,
            ),
        );
    }
}
