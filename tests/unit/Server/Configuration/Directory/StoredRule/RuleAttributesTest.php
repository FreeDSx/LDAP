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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\StoredRule;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RuleAttributesTest extends TestCase
{
    private const OBJECT_CLASS = 'freeDSxTestRule';

    private const PART = 'freeDSxTestPart';

    public function test_a_rule_may_hold_its_own_parts_and_those_of_every_rule(): void
    {
        $this->expectNotToPerformAssertions();

        self::assertRule([
            'objectClass' => ['FREEDSXTESTRULE'],
            'description' => ['Anything else is left to the schema'],
            RuleAttributes::ORDER => ['10'],
            RuleSubjectAttributes::GROUP => ['cn=staff,dc=foo,dc=bar'],
            'FREEDSXTESTPART' => ['a part'],
        ]);
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unknownProvider')]
    public function test_a_rule_of_another_class_or_with_an_unknown_part_is_refused(
        array $attributes,
        string $named,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($named);

        self::assertRule($attributes);
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function unknownProvider(): iterable
    {
        yield 'another class' => [
            ['objectClass' => ['freeDSxServerConfig']],
            self::OBJECT_CLASS,
        ];
        yield 'an unknown part' => [
            [
                'objectClass' => [self::OBJECT_CLASS],
                'freeDSxTestTimeOfDay' => ['night'],
            ],
            'freeDSxTestTimeOfDay',
        ];
        yield 'a part with an option' => [
            [
                'objectClass' => [self::OBJECT_CLASS],
                self::PART . ';x-later' => ['a part'],
            ],
            self::PART . ';x-later',
        ];
    }

    /**
     * @param list<string> $order
     */
    #[DataProvider('unreadableOrderProvider')]
    public function test_a_rule_without_one_whole_number_as_its_order_is_refused(array $order): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(RuleAttributes::ORDER);

        RuleAttributes::orderOf(new SettingValues(Entry::fromArray(
            'cn=a rule,cn=access,cn=shared',
            [RuleAttributes::ORDER => $order],
        )));
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function unreadableOrderProvider(): iterable
    {
        yield 'none' => [[]];
        yield 'a fraction' => [['1.5']];
        yield 'two' => [['1', '2']];
    }

    /**
     * @param list<string> $names
     */
    #[DataProvider('undefinedNameProvider')]
    public function test_a_rule_naming_an_attribute_the_schema_does_not_define_is_refused(
        string $memberAttribute,
        array $names,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('does not define');

        RuleAttributes::assertNamesDefined(
            SchemaResource::Core->load(),
            [RuleSubject::group(
                'cn=staff,dc=foo,dc=bar',
                $memberAttribute,
            )],
            $names,
        );
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function undefinedNameProvider(): iterable
    {
        yield 'where a group lists its members' => [
            'membr',
            ['cn'],
        ];
        yield 'among its other names' => [
            'member',
            ['cn', 'mial'],
        ];
    }

    public function test_values_the_schema_takes_for_the_same_are_kept_once_and_empty_attributes_left_out(): void
    {
        self::assertSame(
            [
                RuleSubjectAttributes::USER => ['cn=alice,dc=foo,dc=bar'],
                self::PART => ['ou=people,dc=foo,dc=bar'],
                'words' => ['read', 'search'],
            ],
            RuleAttributes::distinct(
                [
                    RuleSubjectAttributes::USER => ['cn=alice,dc=foo,dc=bar', 'CN=Alice, DC=foo, DC=bar'],
                    self::PART => ['ou=people,dc=foo,dc=bar', 'OU=People, DC=foo, DC=bar'],
                    'words' => ['read', 'Read', 'search'],
                    'none' => [],
                ],
                [self::PART],
            ),
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private static function assertRule(array $attributes): void
    {
        RuleAttributes::assertRule(
            Entry::fromArray(
                'cn=a rule,cn=access,cn=shared',
                $attributes,
            ),
            self::OBJECT_CLASS,
            [self::PART],
        );
    }
}
