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

namespace Tests\Unit\FreeDSx\Ldap\Server\SearchLimit;

use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitResolver;
use FreeDSx\Ldap\Server\SearchLimit\SubjectLimits;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;

final class SearchLimitResolverTest extends TestCase
{
    private SearchLimits $default;

    protected function setUp(): void
    {
        $this->default = new SearchLimits(maxSearchSize: 1000);
    }

    public function test_it_returns_the_default_when_no_rule_matches(): void
    {
        $resolver = new SearchLimitResolver(
            [],
            $this->default,
        );

        self::assertSame(
            $this->default,
            $resolver->resolve(new AnonToken()),
        );
    }

    public function test_it_returns_the_first_matching_rule_limits(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxSearchSize: 50))],
            $this->default,
        );

        self::assertSame(
            50,
            $resolver->resolve($this->authenticatedToken())->maxSearchSize(),
        );
    }

    public function test_a_rule_keeps_the_server_wide_value_for_a_cap_it_does_not_name(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxSearchLookthrough: 10))],
            new SearchLimits(
                maxSearchSize: 1000,
                maxSearchLookthrough: 5000,
            ),
        );
        $resolved = $resolver->resolve($this->authenticatedToken());

        self::assertSame(
            10,
            $resolved->maxSearchLookthrough(),
        );
        self::assertSame(
            1000,
            $resolved->maxSearchSize(),
        );
    }

    public function test_a_rule_can_still_lift_a_cap_it_names(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxSearchSize: 0))],
            new SearchLimits(maxSearchSize: 1000),
        );

        self::assertSame(
            0,
            $resolver->resolve($this->authenticatedToken())->maxSearchSize(),
        );
    }

    public function test_a_rule_silent_on_paging_sessions_keeps_the_server_wide_cap(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxSearchSize: 50))],
            new SearchLimits(maxPagingSessions: 25),
        );

        self::assertSame(
            25,
            $resolver->resolve($this->authenticatedToken())->maxPagingSessions(),
        );
    }

    public function test_a_rule_can_raise_the_paging_session_cap_for_an_identity(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxPagingSessions: 100))],
            new SearchLimits(maxPagingSessions: 25),
        );

        self::assertSame(
            100,
            $resolver->resolve($this->authenticatedToken())->maxPagingSessions(),
        );
    }

    public function test_a_rule_can_lift_the_paging_session_cap_entirely(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxPagingSessions: 0))],
            new SearchLimits(maxPagingSessions: 25),
        );

        self::assertSame(
            0,
            $resolver->resolve($this->authenticatedToken())->maxPagingSessions(),
        );
    }

    public function test_anonymous_falls_through_authenticated_rule_to_the_default(): void
    {
        $resolver = new SearchLimitResolver(
            [self::authenticated(new SearchLimits(maxSearchSize: 50))],
            $this->default,
        );

        self::assertSame(
            $this->default,
            $resolver->resolve(new AnonToken()),
        );
    }

    public function test_first_matching_rule_wins(): void
    {
        $resolver = new SearchLimitResolver(
            [
                self::authenticated(new SearchLimits(maxSearchSize: 10)),
                new SubjectLimits(
                    Subject::dn('cn=user,dc=foo,dc=bar'),
                    new SearchLimits(maxSearchSize: 20),
                ),
            ],
            $this->default,
        );

        self::assertSame(
            10,
            $resolver->resolve($this->authenticatedToken())->maxSearchSize(),
        );
    }

    public function test_a_rule_whose_subject_cannot_be_decided_gives_way_to_the_next_one(): void
    {
        $resolver = new SearchLimitResolver(
            [
                new SubjectLimits(
                    Subject::administrators(),
                    new SearchLimits(maxSearchSize: 10),
                ),
                self::authenticated(new SearchLimits(maxSearchSize: 20)),
            ],
            $this->default,
        );

        self::assertSame(
            20,
            $resolver->resolve($this->authenticatedToken())->maxSearchSize(),
        );
    }

    private static function authenticated(SearchLimits $limits): SubjectLimits
    {
        return new SubjectLimits(
            Subject::authenticated(),
            $limits,
        );
    }

    private function authenticatedToken(): BindToken
    {
        return BindToken::fromDn(
            'cn=user,dc=foo,dc=bar',
        );
    }
}
