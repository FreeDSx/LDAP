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
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RuleSubjectAttributesTest extends TestCase
{
    private const GROUP = 'cn=helpdesk,ou=groups,dc=foo,dc=bar';

    /**
     * @param list<RuleSubject> $subjects
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('subjectsProvider')]
    public function test_who_a_rule_is_for_is_written_and_read_back(
        array $subjects,
        array $attributes,
    ): void {
        self::assertSame(
            $attributes,
            RuleSubjectAttributes::of($subjects),
        );
        self::assertEquals(
            $subjects,
            self::read($attributes),
        );
    }

    /**
     * @return iterable<string, array{list<RuleSubject>, array<string, list<string>>}>
     */
    public static function subjectsProvider(): iterable
    {
        yield 'every identity' => [
            [
                RuleSubject::anyone(),
                RuleSubject::anonymous(),
                RuleSubject::authenticated(),
                RuleSubject::self(),
                RuleSubject::administrators(),
                RuleSubject::replicas(),
            ],
            [
                RuleSubjectAttributes::IDENTITY => [
                    'anyone',
                    'anonymous',
                    'authenticated',
                    'self',
                    'administrators',
                    'replicas',
                ],
            ],
        ];
        yield 'everyone named' => [
            [
                RuleSubject::user('cn=user,dc=foo,dc=bar'),
                RuleSubject::userSubtree('ou=staff,dc=foo,dc=bar'),
                RuleSubject::group(self::GROUP),
                RuleSubject::node('edge1'),
            ],
            [
                RuleSubjectAttributes::USER => ['cn=user,dc=foo,dc=bar'],
                RuleSubjectAttributes::USER_SUBTREE => ['ou=staff,dc=foo,dc=bar'],
                RuleSubjectAttributes::GROUP => [self::GROUP],
                RuleSubjectAttributes::MEMBER_ATTRIBUTE => ['member'],
                RuleSubjectAttributes::NODE => ['edge1'],
            ],
        ];
        yield 'a group that lists its members in another attribute' => [
            [RuleSubject::group(
                self::GROUP,
                'uniqueMember',
            )],
            [
                RuleSubjectAttributes::GROUP => [self::GROUP],
                RuleSubjectAttributes::MEMBER_ATTRIBUTE => ['uniqueMember'],
            ],
        ];
    }

    public function test_a_group_without_a_member_attribute_lists_its_members_in_the_default(): void
    {
        self::assertEquals(
            [RuleSubject::group(
                self::GROUP,
                'member',
            )],
            self::read([RuleSubjectAttributes::GROUP => [self::GROUP]]),
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unreadableProvider')]
    public function test_who_a_rule_is_for_is_refused_when_not_fully_known(
        array $attributes,
        string $named,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($named);

        self::read($attributes);
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function unreadableProvider(): iterable
    {
        yield 'an unknown identity' => [
            [RuleSubjectAttributes::IDENTITY => ['everyone']],
            RuleSubjectAttributes::IDENTITY,
        ];
        yield 'a member attribute without a group' => [
            [RuleSubjectAttributes::MEMBER_ATTRIBUTE => ['uniqueMember']],
            RuleSubjectAttributes::MEMBER_ATTRIBUTE,
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     *
     * @return list<RuleSubject>
     */
    private static function read(array $attributes): array
    {
        return RuleSubjectAttributes::read(new SettingValues(Entry::fromArray(
            'cn=a rule,cn=access,cn=shared',
            $attributes,
        )));
    }
}
