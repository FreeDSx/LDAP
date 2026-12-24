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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Query;

use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The password policy in effect for an entry: who is told it, when it is returned, and what may be asked of it.
 */
trait EffectivePolicyTestsTrait
{
    private static string $governedDn = 'ou=people,dc=foo,dc=bar';

    public function testTheAdministratorReadsThePolicyInEffectByNamingIt(): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            [[PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [self::$governedDn]]],
            self::attributesOf($this->ldapClient()->search(self::policySearch())),
        );
    }

    public function testThePolicyInEffectIsReturnedOnABaseScopedReadAlongsideOtherAttributes(): void
    {
        $this->authenticateAdmin();

        $entry = $this->ldapClient()->readOrFail(
            self::$governedDn,
            [
                'ou',
                PasswordPolicyOid::OID_PWD_POLICY_SUBENTRY,
            ],
        );

        self::assertSame(
            [
                'ou' => ['people'],
                PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [self::$governedDn],
            ],
            $entry->toArray(),
        );
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function selectionNotNamingThePolicyProvider(): iterable
    {
        yield 'no attributes' => [[]];
        yield 'every user attribute' => [['*']];
        yield 'every operational attribute' => [['+']];
        yield 'the attribute under an option' => [[
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY . ';x-tag',
        ]];
    }

    /**
     * @param list<string> $attributes
     */
    #[DataProvider('selectionNotNamingThePolicyProvider')]
    public function testThePolicyInEffectIsLeftOutUnlessItIsNamed(array $attributes): void
    {
        $this->authenticateAdmin();

        $entry = $this->ldapClient()->readOrFail(
            self::$governedDn,
            $attributes,
        );

        self::assertFalse($entry->has(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY));
    }

    public function testATypesOnlySearchReturnsThePolicyInEffectWithoutItsValue(): void
    {
        $this->authenticateAdmin();

        $entries = $this->ldapClient()->search(self::policySearch()->setAttributesOnly(true));

        self::assertSame(
            [[PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => []]],
            self::attributesOf($entries),
        );
    }

    public function testAnEntryNoPolicyGovernsReportsNone(): void
    {
        $this->authenticateAdmin();

        $entry = $this->ldapClient()->readOrFail(
            'cn=alice,ou=people,dc=foo,dc=bar',
            [PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY],
        );

        self::assertSame(
            [],
            $entry->toArray(),
        );
    }

    public function testAPagedSearchReturnsThePolicyInEffect(): void
    {
        $this->authenticateAdmin();

        $entries = $this->ldapClient()
            ->paging(self::policySearch())
            ->getEntries(10);

        self::assertSame(
            [[PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [self::$governedDn]]],
            self::attributesOf($entries),
        );
    }

    public function testAVlvSearchReturnsThePolicyInEffect(): void
    {
        $this->authenticateAdmin();

        $response = $this->ldapClient()
            ->sendAndReceive(
                self::policySearch(),
                new VlvControl(
                    before: 0,
                    after: 0,
                    offset: 1,
                    count: 0,
                ),
                new SortingControl(SortKey::ascending('ou')),
            )
            ->getResponse();

        self::assertInstanceOf(
            SearchResponse::class,
            $response,
        );
        self::assertSame(
            [[PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [self::$governedDn]]],
            self::attributesOf($response->getEntries()),
        );
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function policyInEffectFilterProvider(): iterable
    {
        $equality = Filters::equal(
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
            self::$governedDn,
        );

        yield 'equality' => [$equality];
        yield 'negated equality' => [Filters::not($equality)];
        yield 'presence' => [Filters::present(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY)];
        yield 'negated presence' => [
            Filters::not(Filters::present(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY)),
        ];
    }

    #[DataProvider('policyInEffectFilterProvider')]
    public function testAFilterOnThePolicyInEffectMatchesNothing(FilterInterface $filter): void
    {
        $this->authenticateAdmin();

        $entries = $this->ldapClient()->search(
            Operations::search(
                $filter,
                '1.1',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $entries,
        );
    }

    public function testANegatedFilterTellsAnotherUserNothingOfThePolicyInEffect(): void
    {
        $this->authenticateUser();

        $matched = [];
        foreach ([self::$governedDn, 'dc=foo,dc=bar'] as $policy) {
            $matched[] = $this->ldapClient()
                ->search(
                    Operations::search(
                        Filters::not(Filters::equal(
                            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                            $policy,
                        )),
                        '1.1',
                    )
                        ->base(self::$governedDn)
                        ->useBaseScope(),
                )
                ->count();
        }

        self::assertSame(
            [1, 1],
            $matched,
        );
    }

    public function testASortOnThePolicyInEffectIsRefused(): void
    {
        $this->authenticateAdmin();

        $response = $this->ldapClient()->send(
            self::policySearch(),
            new SortingControl(SortKey::ascending(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY)),
        );
        $sortResponse = $response?->controls()->getByClass(SortingResponseControl::class);

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $sortResponse?->getResult(),
        );
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function policyInEffectCompareProvider(): iterable
    {
        yield 'the policy in another spelling' => [
            'ou=people,dc=foo,dc=bar',
            'OU=People, dc=foo,dc=bar',
            true,
        ];
        yield 'another policy' => [
            'ou=people,dc=foo,dc=bar',
            'dc=foo,dc=bar',
            false,
        ];
        yield 'an entry no policy governs' => [
            'cn=alice,ou=people,dc=foo,dc=bar',
            'ou=people,dc=foo,dc=bar',
            false,
        ];
    }

    #[DataProvider('policyInEffectCompareProvider')]
    public function testACompareIsAnsweredByThePolicyInEffect(
        string $dn,
        string $policy,
        bool $expected,
    ): void {
        $this->authenticateAdmin();

        self::assertSame(
            $expected,
            $this->ldapClient()->compare(
                $dn,
                PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                $policy,
            ),
        );
    }

    public function testACompareOfThePolicyInEffectWithAValueThatIsNotADnIsRefused(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_ATTRIBUTE_SYNTAX);

        $this->ldapClient()->compare(
            self::$governedDn,
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
            'not-a-dn',
        );
    }

    public function testACompareOfThePolicyInEffectUnderAnOptionIsFalse(): void
    {
        $this->authenticateAdmin();

        self::assertFalse($this->ldapClient()->compare(
            self::$governedDn,
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY . ';x-tag',
            self::$governedDn,
        ));
    }

    public function testACompareDoesNotTellAnotherUserThePolicyInEffect(): void
    {
        $this->authenticateUser();

        self::assertFalse($this->ldapClient()->compare(
            self::$governedDn,
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
            self::$governedDn,
        ));
    }

    public function testWritingThePolicyInEffectIsRefusedNamingTheAttributeThatAssignsOne(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY);

        $this->ldapClient()->send(Operations::modify(
            'cn=alice,ou=people,dc=foo,dc=bar',
            Change::replace(
                PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                self::$governedDn,
            ),
        ));
    }

    private static function policySearch(): SearchRequest
    {
        return Operations::search(
            Filters::equal(
                'ou',
                'people',
            ),
            PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
        )
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
    }

    /**
     * @return list<array<array<string>>>
     */
    private static function attributesOf(Entries $entries): array
    {
        $attributes = [];

        foreach ($entries as $entry) {
            $attributes[] = $entry->toArray();
        }

        return $attributes;
    }
}
