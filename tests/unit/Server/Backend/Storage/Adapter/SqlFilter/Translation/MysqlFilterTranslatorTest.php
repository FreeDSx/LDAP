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

use DateTimeImmutable;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MysqlFilterTranslatorTest extends TestCase
{
    private FilterTranslatorInterface $subject;

    private AttributeContextInterface $schemaContext;

    private ServerOptions $options;

    private ResolvedSchema $schema;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::validatedCore(SchemaValidationMode::Strict)->setDatabaseConfig(TestServerOptions::database(
            PdoConfig::forMysql(
                'mysql:host=127.0.0.1;dbname=test',
                'root',
                'root',
            )->setSubstringIndexMode(SubstringIndexMode::None),
        ));
        $this->schema = new ResolvedSchema(
            $this->options->getSchema(),
            new DateTimeImmutable(),
        );
        $this->schemaContext = Container::forServer(
            $this->options,
            [ResolvedSchema::class => $this->schema],
        )->get(AttributeContextInterface::class);
        $this->subject = $this->translator($this->attributeContext());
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
            't.lc_dn_hash = UNHEX(SHA2(?, 256)) AND l.target_uid = ?',
            $result->sql,
        );
        self::assertSame(
            ['cn=alice,dc=example,dc=com', '#0101'],
            $result->params,
        );
    }

    public function test_a_translation_within_a_naming_context_records_it_but_leaves_its_value_set_whole(): void
    {
        $result = $this->subject->translate(
            new PresentFilter('cn'),
            7,
        );

        self::assertSame(
            [
                false,
                7,
            ],
            [
                str_contains(
                    $result->sql ?? '',
                    'naming_context_id',
                ),
                $result?->namingContextId,
            ],
        );
    }

    public function test_a_translation_within_a_naming_context_scopes_the_trigram_index_but_not_the_value_sets(): void
    {
        $translator = $this->translator(
            $this->attributeContext(),
            new TrigramSubstringIndex(['cn']),
        );

        $sql = $translator->translate(
            new OrFilter(
                new SubstringFilter(
                    'cn',
                    null,
                    null,
                    'smith',
                ),
                new PresentFilter('sn'),
            ),
            7,
        )->sql ?? '';

        self::assertSame(
            [
                2,
                0,
            ],
            [
                substr_count(
                    $sql,
                    'AND t.naming_context_id = 7',
                ),
                substr_count(
                    $sql,
                    's.naming_context_id',
                ),
            ],
        );
    }

    public function test_present_filter_returns_sidecar_presence_exists(): void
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
        self::assertStringStartsWith(
            'entry_id IN (SELECT s.owner_entry_id',
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_present_filter_lowercases_attribute_name(): void
    {
        $result = $this->subject->translate(new PresentFilter('objectClass'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'objectclass'",
            $result->sql,
        );
    }

    public function test_equality_filter_emits_sidecar_value_equality(): void
    {
        $result = $this->subject->translate(new EqualityFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertStringContainsString(
            's.value_lower = ?',
            $result->sql,
        );
        self::assertSame(
            ['alice'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_approximate_filter_translates_same_as_equality(): void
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

    public function test_approximate_filter_with_ascii_value_is_exact(): void
    {
        $result = $this->subject->translate(new ApproximateFilter(
            'cn',
            'Alice',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_approximate_filter_with_non_ascii_value_is_inexact(): void
    {
        $result = $this->subject->translate(new ApproximateFilter(
            'cn',
            'Café',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_equality_filter_with_non_ascii_value_is_inexact(): void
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

    public function test_equality_lowercased_query_value_is_truncated_to_255_chars(): void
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

    public function test_substring_with_non_ascii_fragment_is_inexact(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'Café',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_gte_filter_emits_sidecar_value_gte(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'sn'",
            $result->sql,
        );
        self::assertStringContainsString(
            's.value_lower >= ?',
            $result->sql,
        );
        self::assertSame(
            ['smith'],
            $result->params,
        );
    }

    public function test_gte_emits_numeric_cast_for_integer_ordered_attribute(): void
    {
        $translator = $this->translator($this->attributeContext(integerOrdered: true));

        $result = $translator->translate(new GreaterThanOrEqualFilter('uidNumber', '30'));

        self::assertNotNull($result);
        self::assertStringContainsString(
            'CAST(s.value_lower AS DECIMAL(65,0)) >= CAST(? AS DECIMAL(65,0))',
            $result->sql,
        );
        self::assertTrue($result->isExact);
    }

    #[DataProvider('integerCastRangeProvider')]
    public function test_an_integer_ordering_is_exact_only_inside_the_cast_range(
        FilterInterface $filter,
        bool $isExact,
    ): void {
        $translator = $this->translator($this->attributeContext(integerOrdered: true));

        self::assertSame(
            $isExact,
            $translator->translate($filter)?->isExact,
        );
    }

    /**
     * @return Generator<string, array{FilterInterface, bool}>
     */
    public static function integerCastRangeProvider(): Generator
    {
        yield 'past the signed 64-bit maximum' => [
            new GreaterThanOrEqualFilter(
                'uidNumber',
                '9223372036854775808',
            ),
            true,
        ];
        yield 'the widest decimal' => [
            new GreaterThanOrEqualFilter(
                'uidNumber',
                str_repeat(
                    '9',
                    65,
                ),
            ),
            false,
        ];
        yield 'past the widest decimal' => [
            new LessThanOrEqualFilter(
                'uidNumber',
                '-1' . str_repeat(
                    '0',
                    65,
                ),
            ),
            false,
        ];
    }

    public function test_gte_filter_with_digit_value_is_inexact(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            '100',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_gte_filter_with_ascii_non_digit_value_is_exact(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
    }

    public function test_gte_filter_with_non_ascii_value_is_inexact(): void
    {
        $result = $this->subject->translate(new GreaterThanOrEqualFilter(
            'sn',
            'Smíth',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_lte_filter_emits_sidecar_value_lte(): void
    {
        $result = $this->subject->translate(new LessThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.attr_name_lower = 'sn'",
            $result->sql,
        );
        self::assertStringContainsString(
            's.value_lower <= ?',
            $result->sql,
        );
        self::assertSame(
            ['smith'],
            $result->params,
        );
    }

    public function test_lte_filter_is_always_inexact_under_sidecar_truncation(): void
    {
        $result = $this->subject->translate(new LessThanOrEqualFilter(
            'sn',
            'Smith',
        ));

        self::assertNotNull($result);
        self::assertFalse($result->isExact);
    }

    public function test_attribute_with_option_strips_option_from_sql(): void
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

    public function test_substring_with_starts_with_only_emits_prefix_like(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'Al',
        ));

        self::assertNotNull($result);
        self::assertStringContainsString(
            "s.value_lower LIKE ? ESCAPE '!'",
            $result->sql,
        );
        self::assertSame(
            ['al%'],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_substring_with_ends_with_only_falls_back_to_presence(): void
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
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
        self::assertFalse($result->isExact);
    }

    public function test_substring_with_single_contains_falls_back_to_presence(): void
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
            "s.value_lower LIKE ? ESCAPE '!'",
            $result->sql,
        );
        self::assertSame(
            ['a%'],
            $result->params,
        );
        self::assertFalse($result->isExact);
    }

    public function test_substring_escapes_special_like_characters(): void
    {
        $result = $this->subject->translate(new SubstringFilter(
            'cn',
            'al%ice',
        ));

        self::assertNotNull($result);
        self::assertSame(
            ['al!%ice%'],
            $result->params,
        );
    }

    public function test_and_filter_all_translatable_returns_combined(): void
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

    public function test_and_filter_partial_translatable_is_not_exact(): void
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

    public function test_and_filter_with_no_translatable_children_returns_null(): void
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

    public function test_an_or_across_attributes_keeps_a_seek_for_each_distinct_equality(): void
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
            new EqualityFilter(
                'cn',
                'alice',
            ),
        ));

        self::assertNotNull($result);
        self::assertSame(
            [['alice'], ['smith']],
            array_map(
                static fn(SidecarLeaf $seek): array => $seek->params,
                $result->sidecarSeeks,
            ),
        );
    }

    public function test_or_filter_all_translatable_is_exact(): void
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
        self::assertSame(
            [],
            $result->sidecarSeeks,
        );
        self::assertTrue($result->isExact);
    }

    public function test_or_filter_with_one_untranslatable_child_returns_null(): void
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

    public function test_not_filter_with_translatable_child_returns_not_sql(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new PresentFilter('cn')),
        );

        self::assertNotNull($result);
        self::assertStringStartsWith(
            'NOT (',
            $result->sql,
        );
        self::assertSame(
            [],
            $result->params,
        );
        self::assertTrue($result->isExact);
    }

    public function test_not_present_emits_plain_not_without_presence_guard(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new PresentFilter('cn')),
        );

        self::assertNotNull($result);
        self::assertStringStartsWith(
            'NOT (entry_id IN (',
            $result->sql,
        );
        self::assertStringContainsString(
            "s.attr_name_lower = 'cn'",
            $result->sql,
        );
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

    public function test_not_composite_inner_stays_exact_when_every_leaf_is(): void
    {
        $result = $this->subject->translate(
            new NotFilter(new AndFilter(
                new EqualityFilter(
                    'cn',
                    'Alice',
                ),
                new EqualityFilter(
                    'sn',
                    'Smith',
                ),
            )),
        );

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertStringStartsWith(
            'NOT (',
            $result->sql,
        );
    }

    public function test_not_filter_with_untranslatable_child_returns_null(): void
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
    }

    public function test_supertype_equality_and_prefix_translate_on_mysql(): void
    {
        $subject = $this->translator($this->schemaContext);
        $equality = $subject->translate(new EqualityFilter(
            'name',
            'Alice',
        ));
        $prefix = $subject->translate(new SubstringFilter(
            'name',
            'Ali',
        ));

        self::assertNotNull($equality);
        self::assertTrue($equality->isExact);
        self::assertSame(
            [],
            $equality->sidecarSeeks,
        );
        self::assertStringContainsString(
            "s.attr_name_lower IN ('name', 'cn', 'sn'",
            $equality->sql,
        );
        self::assertNotNull($prefix);
        self::assertTrue($prefix->isExact);
        self::assertStringContainsString(
            "LIKE ? ESCAPE '!'",
            $prefix->sql,
        );
    }

    public function test_distinguished_name_equality_queries_sidecar_and_links_on_mysql(): void
    {
        $subject = $this->translator($this->schemaContext);
        $result = $subject->translate(new EqualityFilter(
            'distinguishedName',
            'CN=Alice,DC=example,DC=com',
        ));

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
    }

    public function test_an_and_past_the_leaf_budget_keeps_64_leaves_with_a_late_value_match_on_mysql(): void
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

    public function test_an_or_past_the_leaf_budget_stays_exact_and_is_checked_by_its_sets_on_mysql(): void
    {
        $result = $this->subject->translate(new OrFilter(...self::presences(100)));

        self::assertNotNull($result);
        self::assertTrue($result->isExact);
        self::assertNull($result->correlatedSql);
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

    private function translator(
        AttributeContextInterface $context,
        SubstringIndexInterface $substringIndex = new NoSubstringIndex(),
    ): FilterTranslatorInterface {
        return Container::forServer(
            $this->options,
            [
                ResolvedSchema::class => $this->schema,
                AttributeContextInterface::class => $context,
                SubstringIndexInterface::class => $substringIndex,
            ],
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
}
