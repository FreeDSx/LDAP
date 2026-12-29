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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Limit;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function ksort;

final class SearchLimitRuleTest extends TestCase
{
    private const HR_SYNC = 'cn=hr-sync,ou=services,dc=foo,dc=bar';

    private SearchLimitRule $subject;

    protected function setUp(): void
    {
        $this->subject = SearchLimitRule::for(
            'hr sync',
            order: 100,
            limits: new SearchLimits(
                maxSearchSize: 0,
                maxSearchLookthrough: 20000,
            ),
        )->to(RuleSubject::user(self::HR_SYNC));
    }

    public function test_it_is_the_entry_to_add_to_the_directory(): void
    {
        $entry = $this->subject
            ->to(RuleSubject::administrators())
            ->describedAs('The nightly HR job reads everyone')
            ->toEntry();
        $attributes = $entry->toArray();
        ksort($attributes);

        self::assertSame(
            'cn=hr sync,cn=limits,cn=shared',
            $entry->getDn()->toString(),
        );
        self::assertSame(
            [
                'cn' => ['hr sync'],
                'description' => ['The nightly HR job reads everyone'],
                'freeDSxLimitLookthrough' => ['20000'],
                'freeDSxLimitSize' => ['0'],
                'freeDSxRuleOrder' => ['100'],
                'freeDSxSubjectIdentity' => ['administrators'],
                'freeDSxSubjectUser' => [self::HR_SYNC],
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxLimitRule'],
            ],
            $attributes,
        );
    }

    public function test_adding_a_subject_leaves_the_rule_it_was_made_from_alone(): void
    {
        $this->subject->to(RuleSubject::anyone());

        self::assertCount(
            1,
            $this->subject->toStored()->subjects,
        );
    }

    #[DataProvider('unusableProvider')]
    public function test_an_unusable_rule_is_refused(SearchLimitRule $rule): void
    {
        $this->expectException(InvalidArgumentException::class);

        $rule->toEntry();
    }

    /**
     * @return iterable<string, array{SearchLimitRule}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'a name that is not UTF-8' => [self::anyone("caf\xE9")];
        yield 'an empty description' => [self::anyone('a rule')->describedAs('')];
        yield 'a description that is not UTF-8' => [self::anyone('a rule')->describedAs("caf\xE9")];
    }

    public function test_an_unusable_rule_is_named_by_what_refuses_it(): void
    {
        $this->expectExceptionMessage('The search limit rule "no one" cannot be used');

        SearchLimitRule::for(
            'no one',
            order: 10,
            limits: new SearchLimits(maxSearchSize: 3),
        )->toEntry();
    }

    private static function anyone(string $name): SearchLimitRule
    {
        return SearchLimitRule::for(
            $name,
            order: 10,
            limits: new SearchLimits(maxSearchSize: 3),
        )->to(RuleSubject::anyone());
    }
}
