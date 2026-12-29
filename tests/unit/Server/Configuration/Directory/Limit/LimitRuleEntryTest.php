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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;

final class LimitRuleEntryTest extends TestCase
{
    public function test_a_rule_is_read_back_from_the_entry_that_stores_it(): void
    {
        $rule = new StoredSearchLimitRule(
            'staff, all',
            100,
            [
                RuleSubject::anonymous(),
                RuleSubject::group(
                    'cn=staff,dc=foo,dc=bar',
                    'uniqueMember',
                ),
            ],
            new SearchLimits(
                maxSearchSize: 0,
                maxLinkedValues: 50,
            ),
            'Everyone but the services',
        );

        self::assertEquals(
            $rule,
            LimitRuleEntry::read(LimitRuleEntry::build($rule)),
        );
    }

    #[DataProvider('dnProvider')]
    public function test_only_an_entry_directly_beneath_the_limits_is_a_rule(
        string $dn,
        bool $isRule,
    ): void {
        self::assertSame(
            $isRule,
            LimitRuleEntry::isRule(new Dn($dn)),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function dnProvider(): iterable
    {
        yield 'beneath the limits' => [
            LimitRuleFixture::dn('a rule'),
            true,
        ];
        yield 'the limits' => [
            ConfigDn::Limits->value,
            false,
        ];
        yield 'beneath a rule' => [
            'cn=extra,' . LimitRuleFixture::dn('a rule'),
            false,
        ];
        yield 'an access rule' => [
            'cn=a rule,' . ConfigDn::Access->value,
            false,
        ];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unreadableProvider')]
    public function test_an_entry_with_a_part_that_is_unknown_malformed_or_missing_is_refused(array $attributes): void
    {
        $this->expectException(InvalidArgumentException::class);

        LimitRuleEntry::read(LimitRuleFixture::entry(
            'a rule',
            $attributes,
        ));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function unreadableProvider(): iterable
    {
        yield 'another class' => [['objectClass' => ['freeDSxAccessRule']]];
        yield 'no order' => [[RuleAttributes::ORDER => []]];
        yield 'no subject' => [[RuleSubjectAttributes::IDENTITY => []]];
        yield 'self' => [[RuleSubjectAttributes::IDENTITY => ['self']]];
        yield 'no limit' => [[LimitRuleFixture::SIZE => []]];
        yield 'a limit that is not a number' => [[LimitRuleFixture::SIZE => ['some']]];
        yield 'a limit on what an entry may hold' => [['freeDSxLimitEntryBytes' => ['5000']]];
        yield 'a part of a later version' => [['freeDSxLimitPerHour' => ['5']]];
    }
}
