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

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * What the storage holds at its edges: values that are binary or large, wide attributes, and long attribute types.
 */
trait StorageBoundsTestsTrait
{
    public function testAddStoresAValueThatIsNotUtf8(): void
    {
        $photo = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x02\x03\xFE";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=binary,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'binary'),
            new Attribute('sn', 'Binary'),
            new Attribute('jpegPhoto', $photo),
        )));

        self::assertSame(
            $photo,
            $this->ldapClient()->read('cn=binary,dc=foo,dc=bar')?->get('jpegPhoto')?->firstValue(),
        );
        self::assertCount(
            1,
            $this->ldapClient()->search(
                Operations::search(Filters::present('jpegPhoto'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
            ),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=binary,dc=foo,dc=bar'));
    }

    public function testAddStoresAValueLargerThanSixtyFourKilobytes(): void
    {
        $value = str_repeat('a', 70000);

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=oversized,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'oversized'),
            new Attribute('sn', 'Oversized'),
            new Attribute('description', $value),
        )));

        self::assertSame(
            $value,
            $this->ldapClient()->read('cn=oversized,dc=foo,dc=bar')?->get('description')?->firstValue(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=oversized,dc=foo,dc=bar'));
    }

    public function testAddStoresAnAttributeWiderThanOneIndexStatement(): void
    {
        $values = [];
        foreach (range(1, 300) as $i) {
            $values[] = "wide value {$i}";
        }

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=wideattr,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'wideattr'),
            new Attribute('sn', 'Wide'),
            new Attribute('description', ...$values),
        )));

        try {
            self::assertCount(
                300,
                $this->ldapClient()->read('cn=wideattr,dc=foo,dc=bar')?->get('description')?->getValues() ?? [],
            );
            self::assertCount(
                1,
                $this->ldapClient()->search(
                    Operations::search(Filters::equal('description', 'wide value 300'), 'cn')
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope(),
                )->toArray(),
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=wideattr,dc=foo,dc=bar'));
        }
    }

    public function testModifyOfAWideAttributeKeepsEveryOtherValueSearchable(): void
    {
        $values = [];
        foreach (range(1, 300) as $i) {
            $values[] = "growing value {$i}";
        }

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=growingattr,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'growingattr'),
            new Attribute('sn', 'Growing'),
            new Attribute('description', ...$values),
        )));

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
                'cn=growingattr,dc=foo,dc=bar',
                Change::add(new Attribute('description', 'growing value 301')),
            )));

            foreach (['growing value 1', 'growing value 301'] as $value) {
                self::assertCount(
                    1,
                    $this->ldapClient()->search(
                        Operations::search(Filters::equal('description', $value), 'cn')
                            ->base('dc=foo,dc=bar')
                            ->useSubtreeScope(),
                    )->toArray(),
                    $value,
                );
            }
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=growingattr,dc=foo,dc=bar'));
        }
    }

    public function testAnEqualityAssertionAtTheIndexLimitDoesNotMatchALongerValue(): void
    {
        // The second key is cut just after a space, which MySQL compares as equal to the prefix without it.
        $entries = [
            'cutatlimit' => str_repeat('l', 255) . 'tail',
            'cutafterspace' => str_repeat('l', 254) . ' tail',
        ];

        $this->asAdmin(function (LdapClient $admin) use ($entries): void {
            foreach ($entries as $cn => $description) {
                $admin->create(new Entry(
                    "cn={$cn},dc=foo,dc=bar",
                    new Attribute('objectClass', 'top', 'inetOrgPerson'),
                    new Attribute('cn', $cn),
                    new Attribute('sn', 'Cut'),
                    new Attribute('description', $description),
                ));
            }
        });

        try {
            foreach ([255, 254] as $length) {
                self::assertSame(
                    [],
                    $this->ldapClient()->search(
                        Operations::search(Filters::equal('description', str_repeat('l', $length)), 'cn')
                            ->base('dc=foo,dc=bar')
                            ->useSubtreeScope(),
                    )->toArray(),
                    "assertion of {$length} characters",
                );
            }
        } finally {
            $this->asAdmin(function (LdapClient $admin) use ($entries): void {
                foreach (array_keys($entries) as $cn) {
                    $admin->delete("cn={$cn},dc=foo,dc=bar");
                }
            });
        }
    }

    public function testAnAttributeTypeWithinTheStorageBoundIsStored(): void
    {
        // The type is undefined, which only a lenient policy waives.
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=lenient',
            ],
        );
        $type = 'a' . str_repeat('b', Attribute::MAX_TYPE_LENGTH - 1);

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::add(new Entry(
            'cn=longattr,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'longattr'),
            new Attribute('sn', 'Long'),
            new Attribute($type, 'value'),
        ))));

        self::assertSame(
            'value',
            $this->ldapClient()->read('cn=longattr,dc=foo,dc=bar')?->get($type)?->firstValue(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=longattr,dc=foo,dc=bar'));
    }

    public function testAnOverLongAttributeTypeIsRefusedAndTheSessionSurvives(): void
    {
        $this->authenticateAdmin();
        $type = 'a' . str_repeat('b', Attribute::MAX_TYPE_LENGTH);

        try {
            $this->ldapClient()->send(
                Operations::add(new Entry(
                    'cn=toolongattr,dc=foo,dc=bar',
                    new Attribute('objectClass', 'top', 'inetOrgPerson'),
                    new Attribute('cn', 'toolongattr'),
                    new Attribute('sn', 'Too Long'),
                    new Attribute($type, 'value'),
                )),
                Controls::relaxRules(),
            );
            self::fail('An attribute type beyond the storage bound should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        // The refusal answers the operation rather than dropping the connection, so the session still serves.
        self::assertNotNull($this->ldapClient()->read('cn=admin,dc=foo,dc=bar'));
    }

    public function testAUniqueMemberUidAtTheLengthKeptIsStoredAndALongerOneIsRefused(): void
    {
        $kept = "cn=user,dc=foo,dc=bar#'" . str_repeat(
            '1',
            LinkTarget::MAX_UID_BITS,
        ) . "'B";
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray(
            'cn=uidlength,dc=foo,dc=bar',
            [
                'cn' => 'uidlength',
                'objectClass' => 'groupOfUniqueNames',
                'uniqueMember' => $kept,
            ],
        ));
        $refused = null;

        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=uidlength,dc=foo,dc=bar',
                Change::add(
                    'uniqueMember',
                    "cn=user,dc=foo,dc=bar#'" . str_repeat(
                        '1',
                        LinkTarget::MAX_UID_BITS + 1,
                    ) . "'B",
                ),
            ));
        } catch (OperationException $e) {
            $refused = $e->getCode();
        }
        $held = $this->ldapClient()->read(
            'cn=uidlength,dc=foo,dc=bar',
            ['uniqueMember'],
        )?->get('uniqueMember')?->getValues();
        $this->ldapClient()->delete('cn=uidlength,dc=foo,dc=bar');

        self::assertSame(
            [ResultCode::ADMIN_LIMIT_EXCEEDED, [$kept]],
            [$refused, $held],
        );
    }

    public function testAnAttributeDescriptionNamingNoTypeIsRefusedWithValidationOff(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
            ],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->ldapClient()->send(Operations::add(new Entry(
            'cn=notype,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'notype'),
            new Attribute('sn', 'No Type'),
            new Attribute(';sn', 'value'),
        )));
    }

    public function testANumericAttributeTypeIsRefusedWithValidationOff(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
            ],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->ldapClient()->send(Operations::add(new Entry(
            'cn=numerictype,dc=foo,dc=bar',
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                'numerictype',
            ),
            new Attribute(
                'sn',
                'Numeric Type',
            ),
            new Attribute(
                '1',
                'value',
            ),
        )));
    }

    public function testANonAsciiAttributeTypeIsRefusedAsUndefinedWithValidationOff(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
            ],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->ldapClient()->send(Operations::add(new Entry(
            'cn=nonascii,dc=foo,dc=bar',
            new Attribute('objectClass', 'top', 'inetOrgPerson'),
            new Attribute('cn', 'nonascii'),
            new Attribute('sn', 'Non Ascii'),
            new Attribute('café', 'value'),
        )));
    }

    public function testAModifyAddingADescriptionNamingNoTypeIsRefusedWithValidationOff(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
            ],
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->ldapClient()->send(Operations::modify(
            'cn=user,dc=foo,dc=bar',
            Change::add(
                ';cn',
                'value',
            ),
        ));
    }

    #[DataProvider('deepMissingBaseRequestProvider')]
    public function testDeepMissingBaseReturnsMatchedDn(RequestInterface $request): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send($request);
            self::fail('A request against a missing deep base should fail with noSuchObject.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::NO_SUCH_OBJECT,
                $e->getCode(),
            );
            self::assertSame(
                'DC=Foo,DC=Bar',
                $e->getMatchedDn()?->toString(),
            );
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function deepMissingBaseRequestProvider(): iterable
    {
        $deepBase = str_repeat(
            'a=1,',
            500,
        ) . 'DC=Foo,DC=Bar';

        yield 'base-scope search' => [
            Operations::search(Filters::present('objectClass'))
                ->base($deepBase)
                ->useBaseScope(),
        ];
        yield 'compare' => [
            Operations::compare(
                $deepBase,
                'cn',
                'x',
            ),
        ];
    }

    #[DataProvider('overLongTargetDnRequestProvider')]
    public function testOverLongTargetDnIsRefusedAndSessionSurvives(RequestInterface $request): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send($request);
            self::fail('An oversized target DN should have been refused with adminLimitExceeded.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->ldapClient()->read('cn=admin,dc=foo,dc=bar'));
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function overLongTargetDnRequestProvider(): iterable
    {
        $overDn = 'cn=' . str_repeat(
            'a',
            Dn::MAX_LENGTH,
        ) . ',dc=foo,dc=bar';

        yield 'search base' => [
            Operations::search(Filters::present('objectClass'))->base($overDn),
        ];
        yield 'compare target' => [
            Operations::compare(
                $overDn,
                'cn',
                'x',
            ),
        ];
        yield 'add entry' => [
            Operations::add(Entry::fromArray(
                $overDn,
                [
                    'objectClass' => ['top', 'person'],
                    'cn' => 'over',
                    'sn' => 'Over',
                ],
            )),
        ];
        yield 'modify dn new rdn' => [
            Operations::rename(
                'cn=user,dc=foo,dc=bar',
                'cn=' . str_repeat(
                    'b',
                    Dn::MAX_LENGTH,
                ),
            ),
        ];
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function numericSiblingAttributeValuesProvider(): array
    {
        return [
            'zero alongside non-numeric text' => ['0', 'alice'],
            'integer alongside leading-zero form' => ['1000', '01000'],
        ];
    }

    #[DataProvider('numericSiblingAttributeValuesProvider')]
    public function testModifyRemovingNumericAttributeValueKeepsSiblingSearchable(
        string $removed,
        string $kept,
    ): void {
        $dn = 'cn=numvals,dc=foo,dc=bar';
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            $dn,
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                'numvals',
            ),
            new Attribute(
                'sn',
                'NumVals',
            ),
            new Attribute(
                'description',
                $removed,
                $kept,
            ),
        )));

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
                $dn,
                Change::delete(
                    'description',
                    $removed,
                ),
            )));

            self::assertCount(
                1,
                $this->ldapClient()->search(
                    Operations::search(
                        Filters::equal(
                            'description',
                            $kept,
                        ),
                        'cn',
                    )
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope(),
                )->toArray(),
            );
            self::assertCount(
                0,
                $this->ldapClient()->search(
                    Operations::search(
                        Filters::equal(
                            'description',
                            $removed,
                        ),
                        'cn',
                    )
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope(),
                )->toArray(),
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyLongIndexedValuePastChar255RemainsSearchableBySubstring(): void
    {
        $prefix = $this->longValuePrefix();
        $dn = 'cn=longmod,dc=foo,dc=bar';
        $this->createLongCnEntry(
            $dn,
            'longmod',
            $prefix . ' oldtail',
        );

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
                $dn,
                Change::delete(
                    'cn',
                    $prefix . ' oldtail',
                ),
                Change::add(
                    'cn',
                    $prefix . ' newtail',
                ),
            )));

            self::assertSame(
                [1, 0],
                [$this->countCnSubstring('newtail'), $this->countCnSubstring('oldtail')],
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyAddingCollidingLongIndexedValueKeepsBothSearchableBySubstring(): void
    {
        $prefix = $this->longValuePrefix();
        $dn = 'cn=longadd,dc=foo,dc=bar';
        $this->createLongCnEntry(
            $dn,
            'longadd',
            $prefix . ' alpha',
        );

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
                $dn,
                Change::add(
                    'cn',
                    $prefix . ' beta',
                ),
            )));

            self::assertSame(
                [1, 1],
                [$this->countCnSubstring('alpha'), $this->countCnSubstring('beta')],
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    public function testModifyDeletingOneCollidingLongIndexedValueKeepsSurvivorSearchable(): void
    {
        $prefix = $this->longValuePrefix();
        $dn = 'cn=longdel,dc=foo,dc=bar';
        $this->createLongCnEntry(
            $dn,
            'longdel',
            $prefix . ' alpha',
            $prefix . ' beta',
        );

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
                $dn,
                Change::delete(
                    'cn',
                    $prefix . ' alpha',
                ),
            )));

            self::assertSame(
                [1, 1, 0],
                [
                    $this->countCnSubstring('beta'),
                    $this->countCnEqual($prefix . ' beta'),
                    $this->countCnSubstring('alpha'),
                ],
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dn));
        }
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function deleteOldRdnProvider(): array
    {
        return [
            'removing old RDN' => [true],
            'keeping old RDN' => [false],
        ];
    }

    #[DataProvider('deleteOldRdnProvider')]
    public function testRenameLongRdnPastChar255RemainsSearchableBySubstring(bool $deleteOldRdn): void
    {
        $prefix = $this->longValuePrefix();
        $oldDn = 'cn=' . $prefix . ' rdnold,dc=foo,dc=bar';
        $newRdn = 'cn=' . $prefix . ' rdnnew';
        $newDn = $newRdn . ',dc=foo,dc=bar';
        $dnToDelete = $oldDn;
        $this->createLongCnEntry(
            $oldDn,
            $prefix . ' rdnold',
        );

        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::rename(
                $oldDn,
                $newRdn,
                $deleteOldRdn,
            )));
            $dnToDelete = $newDn;

            self::assertSame(
                [1, $deleteOldRdn ? 0 : 1],
                [$this->countCnSubstring('rdnnew'), $this->countCnSubstring('rdnold')],
            );
        } finally {
            $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dnToDelete));
        }
    }

    private function longValuePrefix(): string
    {
        return str_repeat(
            'a',
            260,
        );
    }

    private function createLongCnEntry(
        string $dn,
        string ...$cnValues,
    ): void {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            $dn,
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                ...$cnValues,
            ),
            new Attribute(
                'sn',
                'LongVal',
            ),
        )));
    }

    private function countCnEqual(string $value): int
    {
        return count($this->ldapClient()->search(
            Operations::search(
                Filters::equal(
                    'cn',
                    $value,
                ),
                'cn',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->toArray());
    }

    private function countCnSubstring(string $needle): int
    {
        return count($this->ldapClient()->search(
            Operations::search(
                Filters::contains(
                    'cn',
                    $needle,
                ),
                'cn',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->toArray());
    }
}
