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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Write;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;

/**
 * How an attribute's matching rule decides which values a write adds, keeps, or removes.
 */
trait ValueMatchingWriteTestsTrait
{
    public function testAddAcceptsAUniqueMemberCarryingAnIdentifier(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=uidgroup,dc=foo,dc=bar',
            [
                'cn' => 'uidgroup',
                'uniqueMember' => "cn=user,dc=foo,dc=bar#'0101'B",
                'objectClass' => 'groupOfUniqueNames',
            ],
        )));

        $found = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'uniqueMember')
                ->base('cn=uidgroup,dc=foo,dc=bar')
                ->useBaseScope(),
        );
        self::assertSame(
            ["cn=user,dc=foo,dc=bar#'0101'B"],
            $found->first()?->get('uniqueMember')?->getValues(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=uidgroup,dc=foo,dc=bar'));
    }

    public function testAddRejectsAUniqueMemberWhoseNameIsNotADn(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_ATTRIBUTE_SYNTAX);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=baduid,dc=foo,dc=bar',
            [
                'cn' => 'baduid',
                'uniqueMember' => "not a dn#'0101'B",
                'objectClass' => 'groupOfUniqueNames',
            ],
        ));
    }

    public function testUniqueMemberMatchesOnTheNameAndTheIdentifierTogether(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=uidmatch,dc=foo,dc=bar',
            [
                'cn' => 'uidmatch',
                'uniqueMember' => "cn=user,dc=foo,dc=bar#'0101'B",
                'objectClass' => 'groupOfUniqueNames',
            ],
        )));

        $matches = fn(string $assertion): int => count($this->ldapClient()->search(
            Operations::search(Filters::equal('uniqueMember', $assertion))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        ));

        self::assertSame(
            1,
            $matches("cn=user,dc=foo,dc=bar#'0101'B"),
        );
        // RFC 4517 4.2.34: absent from one side and present on the other is a mismatch.
        self::assertSame(
            0,
            $matches('cn=user,dc=foo,dc=bar'),
        );
        self::assertSame(
            0,
            $matches("cn=user,dc=foo,dc=bar#'1111'B"),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=uidmatch,dc=foo,dc=bar'));
    }

    public function testUniqueMemberMatchesAnIdentifierWhoseClosingBIsLowercase(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=uidcase,dc=foo,dc=bar',
            [
                'cn' => 'uidcase',
                'uniqueMember' => "cn=user,dc=foo,dc=bar#'0101'b",
                'objectClass' => 'groupOfUniqueNames',
            ],
        )));

        $found = $this->ldapClient()->search(
            Operations::search(Filters::equal(
                'uniqueMember',
                "cn=user,dc=foo,dc=bar#'0101'B",
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=uidcase,dc=foo,dc=bar'));

        self::assertSame(
            ['cn=uidcase,dc=foo,dc=bar'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $found->toArray(),
            ),
        );
    }

    public function testModifyAddOfACaseVariantOnACaseExactAttributeIsANewValue(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=exactadd,dc=foo,dc=bar',
                [
                    'cn' => 'exactadd',
                    'sn' => 'Exact',
                    'labeledURI' => 'http://Example.COM/A',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->send(Operations::modify(
                'cn=exactadd,dc=foo,dc=bar',
                Change::add(new Attribute('labeledURI', 'http://example.com/a')),
            ));
        });

        $found = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'labeledURI')
                ->base('cn=exactadd,dc=foo,dc=bar')
                ->useBaseScope(),
        );
        self::assertCount(
            2,
            $found->first()?->get('labeledURI')?->getValues() ?? [],
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=exactadd,dc=foo,dc=bar'));
    }

    public function testModifyDeleteOfACaseVariantOnACaseExactAttributeIsRefused(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray(
            'cn=exactdel,dc=foo,dc=bar',
            [
                'cn' => 'exactdel',
                'sn' => 'Exact',
                'labeledURI' => 'http://Example.COM/A',
                'objectClass' => 'inetOrgPerson',
            ],
        ));

        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=exactdel,dc=foo,dc=bar',
                Change::delete(new Attribute('labeledURI', 'http://example.com/a')),
            ));
            self::fail('Deleting a value the entry does not hold should have been rejected.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::NO_SUCH_ATTRIBUTE,
                $e->getCode(),
            );
        }
        $this->authenticateUser();

        $found = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'labeledURI')
                ->base('cn=exactdel,dc=foo,dc=bar')
                ->useBaseScope(),
        );
        self::assertSame(
            ['http://Example.COM/A'],
            $found->first()?->get('labeledURI')?->getValues(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=exactdel,dc=foo,dc=bar'));
    }

    public function testModifyDeleteOfACaseVariantOnACaseIgnoreAttributeSucceeds(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=ignoredel,dc=foo,dc=bar',
                [
                    'cn' => 'ignoredel',
                    'sn' => 'Ignore',
                    'description' => 'Hello World',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->send(Operations::modify(
                'cn=ignoredel,dc=foo,dc=bar',
                Change::delete(new Attribute('description', 'hello world')),
            ));
        });

        $found = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'description')
                ->base('cn=ignoredel,dc=foo,dc=bar')
                ->useBaseScope(),
        );
        self::assertNull($found->first()?->get('description'));

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=ignoredel,dc=foo,dc=bar'));
    }

    public function testModifyDeleteFoldsInsignificantSpaceOnACaseIgnoreAttribute(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=spacedel,dc=foo,dc=bar',
                [
                    'cn' => 'spacedel',
                    'sn' => 'Space',
                    'description' => 'Hello World',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            // RFC 4518 §2.6.1 folds inner whitespace, so the doubled space names the stored value.
            $admin->send(Operations::modify(
                'cn=spacedel,dc=foo,dc=bar',
                Change::delete(new Attribute('description', 'Hello  World')),
            ));
        });

        $found = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'description')
                ->base('cn=spacedel,dc=foo,dc=bar')
                ->useBaseScope(),
        );
        self::assertNull($found->first()?->get('description'));

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=spacedel,dc=foo,dc=bar'));
    }

    public function testAddRejectsEquivalentPostalAddressValuesDifferingOnlyAroundSeparators(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=listdupe,dc=foo,dc=bar',
            [
                'cn' => 'listdupe',
                'sn' => 'ListDupe',
                'postalAddress' => [
                    '1 Main St$Springfield',
                    '1 Main St $ Springfield',
                ],
                'objectClass' => 'inetOrgPerson',
            ],
        ));
    }

    public function testAddKeepsEscapedDollarDistinctFromSeparatorOnPostalAddress(): void
    {
        $dn = 'cn=listescape,dc=foo,dc=bar';
        $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => 'listescape',
                'sn' => 'ListEscape',
                'postalAddress' => [
                    'a\24b',
                    'a$b',
                ],
                'objectClass' => 'inetOrgPerson',
            ],
        )));

        try {
            $found = $this->ldapClient()->search(
                Operations::search(
                    Filters::present('objectClass'),
                    'postalAddress',
                )
                    ->base($dn)
                    ->useBaseScope(),
            );
            self::assertSame(
                ['a\24b', 'a$b'],
                $found->first()?->get('postalAddress')?->getValues(),
            );
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyDeleteMatchesPostalAddressAcrossSpacesAroundSeparators(): void
    {
        $dn = 'cn=listdel,dc=foo,dc=bar';
        $this->asAdmin(static function (LdapClient $admin) use ($dn): void {
            $admin->create(Entry::fromArray(
                $dn,
                [
                    'cn' => 'listdel',
                    'sn' => 'ListDel',
                    'postalAddress' => [
                        '1 Main St$Springfield',
                        'Box\5c42$Annex',
                    ],
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->send(Operations::modify(
                $dn,
                Change::delete(new Attribute(
                    'postalAddress',
                    '1 Main St $ Springfield',
                    'Box\5C42 $ Annex',
                )),
            ));
        });

        try {
            $found = $this->ldapClient()->search(
                Operations::search(
                    Filters::present('objectClass'),
                    'postalAddress',
                )
                    ->base($dn)
                    ->useBaseScope(),
            );
            self::assertNull($found->first()?->get('postalAddress'));
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyDeleteOfAValueKeepsALongerValueWhoseIndexKeyOnlyAddsATrailingSpace(): void
    {
        $dn = $this->storePaddedDescriptionsAndDelete(
            'padlong',
            self::paddedDescription(),
        );

        try {
            self::assertSame(
                [$dn],
                $this->dnsMatching(Filters::endsWith(
                    'description',
                    'tailvalue',
                )),
            );
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyDeleteOfAValueKeepsAShorterValueWhoseIndexKeyOnlyLacksATrailingSpace(): void
    {
        $dn = $this->storePaddedDescriptionsAndDelete(
            'padshort',
            self::paddedDescription() . ' tailvalue',
        );

        try {
            self::assertSame(
                [$dn],
                $this->dnsMatching(Filters::equal(
                    'description',
                    self::paddedDescription(),
                )),
            );
        } finally {
            $this->asAdmin(static fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    /**
     * A value one character short of the index key length, which the longer value's key extends by a space.
     */
    private static function paddedDescription(): string
    {
        return str_repeat(
            'q',
            254,
        );
    }

    private function storePaddedDescriptionsAndDelete(
        string $cn,
        string $deleted,
    ): string {
        $dn = "cn=$cn,dc=foo,dc=bar";
        $this->asAdmin(static function (LdapClient $admin) use ($dn, $cn, $deleted): void {
            $admin->create(Entry::fromArray(
                $dn,
                [
                    'cn' => $cn,
                    'sn' => 'Pad',
                    'description' => [
                        self::paddedDescription(),
                        self::paddedDescription() . ' tailvalue',
                    ],
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->send(Operations::modify(
                $dn,
                Change::delete(new Attribute(
                    'description',
                    $deleted,
                )),
            ));
        });

        return $dn;
    }
}
