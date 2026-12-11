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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\SidecarRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;

final class SidecarRowsTest extends TestCase
{
    private const DN = 'cn=u1,dc=example,dc=com';

    private SidecarRows $subject;

    protected function setUp(): void
    {
        $this->subject = $this->rowsFor(
            SchemaResource::Core->load(),
            ['cn'],
        );
    }

    public function test_for_entry_omits_linked_values_and_keeps_originals_only_where_read(): void
    {
        $rows = $this->subject->forEntry($this->entry([
            'cn' => 'Smith',
            'description' => 'Unindexed',
            'member' => 'cn=alice,dc=example,dc=com',
        ]));

        self::assertSame(
            [
                ['cn', 'smith', 'smith'],
                ['description', 'unindexed', ''],
            ],
            $rows,
        );
    }

    public function test_diff_replaces_bucket_when_long_value_changes_past_char_255(): void
    {
        $prefix = $this->longPrefix();
        $key = $this->truncatedPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => $prefix . ' newtail']),
            $this->entry(['cn' => $prefix . ' oldtail']),
        );

        self::assertSame(
            [[['cn', $key]], [['cn', $key, $prefix . ' newtail']]],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_replaces_bucket_with_both_values_when_adding_a_colliding_long_value(): void
    {
        $prefix = $this->longPrefix();
        $key = $this->truncatedPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => [$prefix . ' alpha', $prefix . ' beta']]),
            $this->entry(['cn' => $prefix . ' alpha']),
        );

        self::assertSame(
            [
                [['cn', $key]],
                [
                    ['cn', $key, $prefix . ' alpha'],
                    ['cn', $key, $prefix . ' beta'],
                ],
            ],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_adds_both_colliding_long_values_introduced_together(): void
    {
        $prefix = $this->longPrefix();
        $key = $this->truncatedPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => ['short', $prefix . ' first', $prefix . ' second']]),
            $this->entry(['cn' => 'short']),
        );

        self::assertSame(
            [
                [],
                [
                    ['cn', $key, $prefix . ' first'],
                    ['cn', $key, $prefix . ' second'],
                ],
            ],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_replaces_bucket_with_only_the_survivor_when_deleting_a_colliding_value(): void
    {
        $prefix = $this->longPrefix();
        $key = $this->truncatedPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => $prefix . ' beta']),
            $this->entry(['cn' => [$prefix . ' alpha', $prefix . ' beta']]),
        );

        self::assertSame(
            [[['cn', $key]], [['cn', $key, $prefix . ' beta']]],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_replaces_bucket_when_an_option_bearing_colliding_value_changes(): void
    {
        $prefix = $this->longPrefix();
        $key = $this->truncatedPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => $prefix . ' baseval', 'cn;lang-en' => $prefix . ' optnew']),
            $this->entry(['cn' => $prefix . ' baseval', 'cn;lang-en' => $prefix . ' optold']),
        );

        self::assertSame(
            [
                [['cn', $key]],
                [
                    ['cn', $key, $prefix . ' baseval'],
                    ['cn', $key, $prefix . ' optnew'],
                ],
            ],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_replaces_bucket_when_prepared_value_expands_past_char_255(): void
    {
        $sharp = str_repeat(
            'ß',
            130,
        );
        $preparedPrefix = str_repeat(
            'ss',
            130,
        );
        $key = substr(
            $preparedPrefix,
            0,
            255,
        );
        $delta = $this->subject->diff(
            $this->entry(['cn' => $sharp . ' newtail']),
            $this->entry(['cn' => $sharp . ' oldtail']),
        );

        self::assertSame(
            [[['cn', $key]], [['cn', $key, $preparedPrefix . ' newtail']]],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_leaves_colliding_bucket_untouched_when_only_raw_spelling_order_changes(): void
    {
        $prefix = $this->longPrefix();
        $delta = $this->subject->diff(
            $this->entry(['cn' => [$prefix . ' alpha', $prefix . ' Beta', 'short']]),
            $this->entry(['cn' => [$prefix . ' Alpha', $prefix . ' beta']]),
        );

        self::assertSame(
            [[], [['cn', 'short', 'short']]],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_emits_no_rows_for_non_original_attribute_changing_past_char_255(): void
    {
        $prefix = $this->longPrefix();
        $delta = $this->subject->diff(
            $this->entry(['description' => $prefix . ' newtail']),
            $this->entry(['description' => $prefix . ' oldtail']),
        );

        self::assertSame(
            [['description'], [], []],
            [$delta->changedAttributes, $delta->removed, $delta->added],
        );
    }

    public function test_diff_keeps_deleted_numeric_keys_as_strings_on_both_paths(): void
    {
        $delta = $this->subject->diff(
            $this->entry(['cn' => '01000', 'description' => '01000']),
            $this->entry(['cn' => ['0', '1000', '01000'], 'description' => ['0', '1000', '01000']]),
        );

        self::assertSame(
            [
                ['cn', '0'],
                ['cn', '1000'],
                ['description', '0'],
                ['description', '1000'],
            ],
            $delta->removed,
        );
    }

    public function test_diff_replaces_bucket_when_equality_and_substring_rules_diverge(): void
    {
        $schema = SchemaResource::Core->load()->addAttributeType(new AttributeType(
            '1.500.47',
            ['mixedTag'],
            equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            substringOid: MatchingRuleOid::OID_CASE_EXACT_SUBSTRINGS_MATCH,
        ));
        $subject = $this->rowsFor(
            $schema,
            ['mixedTag'],
        );
        $delta = $subject->diff(
            $this->entry(['mixedTag' => 'ALICE']),
            $this->entry(['mixedTag' => 'Alice']),
        );

        self::assertSame(
            [[['mixedtag', 'alice']], [['mixedtag', 'alice', 'ALICE']]],
            [$delta->removed, $delta->added],
        );
    }

    public function test_diff_replaces_empty_key_bucket_when_colliding_non_utf8_value_changes(): void
    {
        $delta = $this->subject->diff(
            $this->entry(['cn' => ['', "abc\xff newtail"]]),
            $this->entry(['cn' => ['', "abc\xff oldtail"]]),
        );

        self::assertSame(
            [
                [['cn', '']],
                [
                    ['cn', '', ''],
                    ['cn', '', "abc\xff newtail"],
                ],
            ],
            [$delta->removed, $delta->added],
        );
    }

    /**
     * @param list<string> $indexedAttributes
     */
    private function rowsFor(
        Schema $schema,
        array $indexedAttributes,
    ): SidecarRows {
        return new SidecarRows(
            new AttributeIndexForms(
                $schema,
                new EqualityComparatorResolver($schema),
            ),
            new LinkedAttributes($schema),
            new Fts5SubstringIndex($indexedAttributes),
        );
    }

    /**
     * @param array<string, string|list<string>> $attributes
     */
    private function entry(array $attributes): Entry
    {
        $list = [];
        foreach ($attributes as $name => $values) {
            $list[] = new Attribute(
                $name,
                ...(is_array($values) ? $values : [$values]),
            );
        }

        return new Entry(
            new Dn(self::DN),
            ...$list,
        );
    }

    private function longPrefix(): string
    {
        return str_repeat(
            'a',
            260,
        );
    }

    private function truncatedPrefix(): string
    {
        return str_repeat(
            'a',
            255,
        );
    }
}
