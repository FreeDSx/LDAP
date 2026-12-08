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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;

/**
 * Single filter items answered by the type's own equality, substring, and ordering rules.
 */
trait FilterMatchingTestsTrait
{
    public function testAnUnrecognizedMatchingRuleDoesNotFailTheWholeSearch(): void
    {
        $this->authenticateUser();

        // The bad assertion is Undefined, so the disjunction still returns what its other branch matches.
        $entries = $this->ldapClient()->search(
            Operations::search(Filters::or(
                Filters::equal('cn', 'alice'),
                Filters::extensible('cn', 'alice', '9.9.9.9', false),
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            1,
            $entries,
        );
    }

    public function testSearchFilterAppliesTheSchemaDeclaredMatchingRule(): void
    {
        $this->authenticateUser();

        $exact = $this->ldapClient()->search(
            Operations::search(Filters::equal('labeledURI', 'A1b2C3'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        // The schema matches labeledURI case-exactly. Storage post-filters results itself, so a case-folded
        // value matching here would mean that path evaluated without the schema.
        $caseFolded = $this->ldapClient()->search(
            Operations::search(Filters::equal('labeledURI', 'a1b2c3'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            1,
            $exact,
        );
        self::assertCount(
            0,
            $caseFolded,
        );
    }

    public function testAnUpperCaseEntryUuidMatchesInAFilterAndACompare(): void
    {
        $this->authenticateUser();

        $alice = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'), 'entryUUID')
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->first();
        $uuid = strtoupper((string) $alice?->get('entryUUID')?->firstValue());

        $matched = $this->ldapClient()->search(
            Operations::search(Filters::equal('entryUUID', $uuid))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            ['cn=alice,ou=people,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $matched->toArray(),
            ),
        );
        self::assertTrue($this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'entryUUID',
            $uuid,
        ));
    }

    public function testSubstringStartsWithMatches(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::startsWith('cn', 'al'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    public function testSubstringStartsWithIgnoresCaseUnderACaseIgnoreRule(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::startsWith('cn', 'AL'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            ['cn=alice,ou=people,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries->toArray(),
            ),
        );
    }

    public function testSubstringStartsWithTreatsLikeWildcardsLiterally(): void
    {
        $this->authenticateUser();

        $underscore = $this->ldapClient()->search(
            Operations::search(Filters::startsWith('cn', 'a_'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        $percent = $this->ldapClient()->search(
            Operations::search(Filters::startsWith('cn', 'a%'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $underscore,
        );
        self::assertCount(
            0,
            $percent,
        );
    }

    public function testSubstringContainsMatches(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::contains('cn', 'lic'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    public function testSubstringEndsWithMatches(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::endsWith('cn', 'ice'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    public function testSubstringContainsMatchesAValueOnlyItsPreparationHoldsTheFragmentIn(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=prepared-contains,dc=foo,dc=bar',
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'prepared-contains',
                'sn' => "Haupt\u{00AD}straße Nord",
            ],
        )));

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::contains(
                'sn',
                'STRASSE',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            ['cn=prepared-contains,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries->toArray(),
            ),
        );
    }

    public function testSubstringEndsWithMatchesAValueOnlyItsPreparationHoldsTheFragmentIn(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=prepared-ends,dc=foo,dc=bar',
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'prepared-ends',
                'sn' => "Neben\u{00AD}gaße",
            ],
        )));

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::endsWith(
                'sn',
                'GASSE',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            ['cn=prepared-ends,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries->toArray(),
            ),
        );
    }

    public function testEqualityMatchesAValueNormalizationTurnsIntoCapitalLetters(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=normalized-equality,dc=foo,dc=bar',
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'normalized-equality',
                'sn' => "\u{2121}",
            ],
        )));

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::equal(
                'sn',
                'tel',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            ['cn=normalized-equality,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries->toArray(),
            ),
        );
    }

    public function testGteAsciiExcludesLowerValue(): void
    {
        $this->authenticateUser();

        // Scope to ou=people so cn=user (which would match cn >= 'alicf') is excluded.
        $entries = $this->ldapClient()->search(
            Operations::search(Filters::gte('cn', 'alicf'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        // 'alice' < 'alicf' lexicographically
        self::assertCount(0, $entries);
    }

    public function testLteAsciiIncludesMatchingValue(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::and(
                Filters::present('cn'),
                Filters::lte('cn', 'alice'),
            ))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    /**
     * uidNumber declares the INTEGER syntax, so 99 is below 100 rather than above it bytewise.
     */
    public function testGteOnAnIntegerAttributeOrdersNumerically(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::gte('uidNumber', '100'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        // Bytewise, '99' would also be at or above '100'.
        self::assertCount(1, $entries);
        self::assertSame(
            'cn=Smith\\, John,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    public function testLteOnAnIntegerAttributeOrdersNumerically(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::lte('uidNumber', '100'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        // Bytewise, '99' would sort above '100' and be excluded.
        self::assertCount(2, $entries);
    }

    public function testNotEqualityExcludesMatches(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::and(
                Filters::present('cn'),
                Filters::not(Filters::equal('cn', 'alice')),
            ))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        // Under ou=people only alice exists in the seed; NOT-equal alice leaves zero matches.
        self::assertCount(0, $entries);
    }

    public function testListEqualityMatchesComponentByComponentOnPostalAndRegisteredAddress(): void
    {
        $dn = 'cn=list-equality,dc=foo,dc=bar';
        $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'list-equality',
                'sn' => 'List',
                'postalAddress' => [
                    '1 Main St$Springfield',
                    '\241,000,000 Sweepstakes$PO Box 1',
                    'Box\5C42$Annex',
                ],
                'registeredAddress' => [
                    '1 Main St$Springfield',
                    '\241,000,000 Sweepstakes$PO Box 1',
                    'Box\5C42$Annex',
                ],
            ],
        )));

        try {
            $this->authenticateUser();

            foreach (['postalAddress', 'registeredAddress'] as $attribute) {
                $matches = fn(string $value): array => array_map(
                    static fn(Entry $entry): string => $entry->getDn()->toString(),
                    $this->ldapClient()->search(
                        Operations::search(Filters::equal(
                            $attribute,
                            $value,
                        ))
                            ->base('dc=foo,dc=bar')
                            ->useSubtreeScope(),
                    )->toArray(),
                );

                self::assertSame(
                    [$dn],
                    $matches('1 Main St $ Springfield'),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $matches('  1  main  st $ SPRINGFIELD '),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $matches('\241,000,000 sweepstakes $ PO Box 1'),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $matches('Box\5c42 $ Annex'),
                    $attribute,
                );
                self::assertSame(
                    [],
                    $matches('1 Main St'),
                    $attribute,
                );
                self::assertSame(
                    [],
                    $matches('1 Main St\24Springfield'),
                    $attribute,
                );
                self::assertTrue(
                    $this->ldapClient()->compare(
                        $dn,
                        $attribute,
                        '1 Main St $ Springfield',
                    ),
                    $attribute,
                );
                self::assertTrue(
                    $this->ldapClient()->compare(
                        $dn,
                        $attribute,
                        'Box\5c42 $ Annex',
                    ),
                    $attribute,
                );
                self::assertFalse(
                    $this->ldapClient()->compare(
                        $dn,
                        $attribute,
                        '1 Main St\24Springfield',
                    ),
                    $attribute,
                );
            }
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testListSubstringsStayWithinLinesAndMatchUnescapedSpecials(): void
    {
        $dn = 'cn=list-substrings,dc=foo,dc=bar';
        $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'list-substrings',
                'sn' => 'ListSub',
                'postalAddress' => [
                    '1 Main St$Springfield',
                    '\241,000,000 Sweepstakes$PO Box 1',
                    'Box\5C42$Annex',
                ],
                'registeredAddress' => [
                    '1 Main St$Springfield',
                    '\241,000,000 Sweepstakes$PO Box 1',
                    'Box\5C42$Annex',
                ],
            ],
        )));

        try {
            $this->authenticateUser();

            foreach (['postalAddress', 'registeredAddress'] as $attribute) {
                $search = fn(
                    ?string $startsWith,
                    ?string $endsWith,
                    string ...$contains,
                ): array => array_map(
                    static fn(Entry $entry): string => $entry->getDn()->toString(),
                    $this->ldapClient()->search(
                        Operations::search(Filters::substring(
                            $attribute,
                            $startsWith,
                            $endsWith,
                            ...$contains,
                        ))
                            ->base('dc=foo,dc=bar')
                            ->useSubtreeScope(),
                    )->toArray(),
                );

                self::assertSame(
                    [$dn],
                    $search(
                        '1 Main St',
                        'Springfield',
                    ),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $search(
                        '$1,000',
                        null,
                    ),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $search(
                        null,
                        null,
                        '$1,000',
                    ),
                    $attribute,
                );
                self::assertSame(
                    [$dn],
                    $search(
                        'box\\42',
                        null,
                    ),
                    $attribute,
                );
                self::assertSame(
                    [],
                    $search(
                        null,
                        null,
                        'StSpringfield',
                    ),
                    $attribute,
                );
                self::assertSame(
                    [],
                    $search(
                        null,
                        null,
                        'St$Springfield',
                    ),
                    $attribute,
                );
                self::assertSame(
                    [],
                    $search(
                        '1 Main St$',
                        null,
                    ),
                    $attribute,
                );
            }
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }
}
