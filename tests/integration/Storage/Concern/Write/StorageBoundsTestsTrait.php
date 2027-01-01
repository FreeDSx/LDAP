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
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * What the storage holds at its edges: values that are binary or large, wide attributes, and long attribute types.
 */
trait StorageBoundsTestsTrait
{
    private const DEFAULT_MAX_VALUE_BYTES = 32_768;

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

    public function testAddKeepsTwoPhotosThatDifferOnlyInLetterCase(): void
    {
        $upper = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00ABC  DEF";
        $lower = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00abc def";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=twophotos,dc=foo,dc=bar',
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                'twophotos',
            ),
            new Attribute(
                'sn',
                'Two Photos',
            ),
            new Attribute(
                'jpegPhoto',
                $upper,
                $lower,
            ),
        )));

        self::assertSame(
            [$upper, $lower],
            $this->ldapClient()->read('cn=twophotos,dc=foo,dc=bar')?->get('jpegPhoto')?->getValues(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=twophotos,dc=foo,dc=bar'));
    }

    public function testAnEqualitySearchOnAPhotoMatchesOnlyItsExactBytes(): void
    {
        $photo = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00ABC";

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=onephoto,dc=foo,dc=bar',
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                'onephoto',
            ),
            new Attribute(
                'sn',
                'One Photo',
            ),
            new Attribute(
                'jpegPhoto',
                $photo,
            ),
        )));

        self::assertSame(
            [1, 0],
            [
                $this->photoMatches($photo),
                $this->photoMatches("\xFF\xD8\xFF\xE0\x00\x10JFIF\x00abc"),
            ],
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=onephoto,dc=foo,dc=bar'));
    }

    public function testAnOrderingSearchOnAPhotoComparesItsBytes(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(new Entry(
            'cn=orderedphoto,dc=foo,dc=bar',
            new Attribute(
                'objectClass',
                'top',
                'inetOrgPerson',
            ),
            new Attribute(
                'cn',
                'orderedphoto',
            ),
            new Attribute(
                'sn',
                'Ordered Photo',
            ),
            new Attribute(
                'jpegPhoto',
                "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00B",
            ),
        )));

        self::assertSame(
            [1, 0],
            [
                $this->photosAtLeast("\xFF\xD8\xFF\xE0\x00\x10JFIF\x00A"),
                $this->photosAtLeast("\xFF\xD8\xFF\xE0\x00\x10JFIF\x00a"),
            ],
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=orderedphoto,dc=foo,dc=bar'));
    }

    public function testAddStoresAValueLargerThanSixtyFourKilobytes(): void
    {
        $value = self::photoOf(70_000);

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=oversized,dc=foo,dc=bar',
            [
                'objectClass' => [
                    'top',
                    'inetOrgPerson',
                ],
                'cn' => 'oversized',
                'sn' => 'Oversized',
                'jpegPhoto' => $value,
            ],
        )));

        self::assertSame(
            $value,
            $this->ldapClient()->read('cn=oversized,dc=foo,dc=bar')?->get('jpegPhoto')?->firstValue(),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete('cn=oversized,dc=foo,dc=bar'));
    }

    public function testAValuePastTheSizeLimitIsRefusedAndTheSessionSurvives(): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send(
                Operations::add(Entry::fromArray(
                    'cn=toolargevalue,dc=foo,dc=bar',
                    [
                        'objectClass' => [
                            'top',
                            'inetOrgPerson',
                        ],
                        'cn' => 'toolargevalue',
                        'sn' => 'Too Large',
                        'description' => str_repeat(
                            'x',
                            self::DEFAULT_MAX_VALUE_BYTES + 1,
                        ),
                    ],
                )),
                Controls::relaxRules(),
            );
            self::fail('A value beyond the size limit should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertNull($this->ldapClient()->read('cn=toolargevalue,dc=foo,dc=bar'));
    }

    public function testTheValueLimitsHoldWithValidationOff(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
                '--max-attribute-values=' . EntryLimitSettings::MIN_ATTRIBUTE_VALUES,
            ],
        );
        $this->authenticateAdmin();
        $refusals = [];

        foreach ([
            'a value past the size limit' => [str_repeat(
                'x',
                self::DEFAULT_MAX_VALUE_BYTES + 1,
            )],
            'more values than the limit' => array_map(
                strval(...),
                range(
                    0,
                    EntryLimitSettings::MIN_ATTRIBUTE_VALUES,
                ),
            ),
        ] as $case => $values) {
            try {
                $this->ldapClient()->create(Entry::fromArray(
                    'cn=unvalidated,dc=foo,dc=bar',
                    [
                        'objectClass' => [
                            'top',
                            'inetOrgPerson',
                        ],
                        'cn' => 'unvalidated',
                        'sn' => 'Unvalidated',
                        'description' => $values,
                    ],
                ));
                $refusals[$case] = null;
            } catch (OperationException $e) {
                $refusals[$case] = $e->getCode();
            }
        }

        self::assertSame(
            [
                'a value past the size limit' => ResultCode::ADMIN_LIMIT_EXCEEDED,
                'more values than the limit' => ResultCode::ADMIN_LIMIT_EXCEEDED,
            ],
            $refusals,
        );
    }

    public function testAPhotoPastItsOwnSizeLimitIsRefused(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=toolargephoto,dc=foo,dc=bar',
            [
                'objectClass' => [
                    'top',
                    'inetOrgPerson',
                ],
                'cn' => 'toolargephoto',
                'sn' => 'Too Large',
                'jpegPhoto' => self::photoOf(1_048_577),
            ],
        ));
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
        $type = 'a' . str_repeat(
            'b',
            Attribute::MAX_DESCRIPTION_LENGTH - 1,
        );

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
        $type = 'a' . str_repeat(
            'b',
            Attribute::MAX_DESCRIPTION_LENGTH,
        );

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

    public function testAnOverLongAttributeOptionIsRefusedAndTheSessionSurvives(): void
    {
        $this->authenticateAdmin();
        $description = str_pad(
            'description;x-',
            Attribute::MAX_DESCRIPTION_LENGTH + 1,
            'o',
        );

        try {
            $this->ldapClient()->send(
                Operations::add(Entry::fromArray(
                    'cn=toolongoption,dc=foo,dc=bar',
                    [
                        'objectClass' => [
                            'top',
                            'inetOrgPerson',
                        ],
                        'cn' => 'toolongoption',
                        'sn' => 'Too Long',
                        $description => 'value',
                    ],
                )),
                Controls::relaxRules(),
            );
            self::fail('An attribute option beyond the storage bound should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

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

    public function testAnAddWithValidationOffStoresTheSuperclassesOfItsObjectClassAndMatchesThem(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--validation-mode=off',
            ],
        );
        $this->asAdmin(static fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=subclassed,dc=foo,dc=bar',
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['subclassed'],
                'sn' => ['Subclassed'],
            ],
        )));

        self::assertEqualsCanonicalizing(
            ['inetOrgPerson', 'organizationalPerson', 'person', 'top'],
            $this->ldapClient()->read(
                'cn=subclassed,dc=foo,dc=bar',
                ['objectClass'],
            )?->get('objectClass')?->getValues() ?? [],
        );
        self::assertCount(
            1,
            $this->ldapClient()->search(Operations::search(
                Filters::and(
                    Filters::equal(
                        'objectClass',
                        'person',
                    ),
                    Filters::equal(
                        'cn',
                        'subclassed',
                    ),
                ),
                '1.1',
            )->base('dc=foo,dc=bar')->useSubtreeScope()),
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

    #[DataProvider('validationModeProvider')]
    public function testAnOptionOutsideTheAttributeGrammarIsRefusedByAnAddAndAModify(string $mode): void
    {
        $this->restartUnderValidationMode($mode);
        $codes = [];

        foreach (['x-é', 'x y', "x\nfoo"] as $i => $option) {
            $codes[] = $this->codeAnswering(Operations::add(Entry::fromArray(
                "cn=badoption{$i},dc=foo,dc=bar",
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ["badoption{$i}"],
                    'sn' => ['Bad'],
                    "description;{$option}" => ['value'],
                ],
            )));
            $codes[] = $this->codeAnswering(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::add(
                    "description;{$option}",
                    'value',
                ),
            ));
        }

        self::assertSame(
            array_fill(
                0,
                6,
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            ),
            $codes,
        );
    }

    #[DataProvider('validationModeProvider')]
    public function testUserPasswordUnderAnOptionIsRefusedByAnAddAndAModify(string $mode): void
    {
        $this->restartUnderValidationMode($mode);
        $add = $this->codeAnswering(Operations::add(Entry::fromArray(
            'cn=taggedpassword,dc=foo,dc=bar',
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['taggedpassword'],
                'sn' => ['Tagged'],
                'userPassword;x-a' => ['Tagged-Secret-1234'],
            ],
        )));
        $this->authenticateUser();

        self::assertSame(
            [
                ResultCode::CONSTRAINT_VIOLATION,
                ResultCode::CONSTRAINT_VIOLATION,
            ],
            [
                $add,
                $this->codeAnswering(Operations::modify(
                    'cn=user,dc=foo,dc=bar',
                    Change::add(
                        'userPassword;lang-en',
                        'Tagged-Secret-1234',
                    ),
                )),
            ],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function validationModeProvider(): array
    {
        return [
            'strict' => ['strict'],
            'off' => ['off'],
        ];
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

    public function testAnEntryIsStoredAndRenamedWithADnAtTheLengthLimit(): void
    {
        $length = Dn::MAX_LENGTH - strlen('cn=,dc=foo,dc=bar');
        $oldCn = str_repeat(
            'a',
            $length,
        );
        $newCn = str_repeat(
            'b',
            $length,
        );
        $newDn = "cn={$newCn},dc=foo,dc=bar";
        $this->createLongCnEntry(
            "cn={$oldCn},dc=foo,dc=bar",
            $oldCn,
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->rename(
            "cn={$oldCn},dc=foo,dc=bar",
            "cn={$newCn}",
        ));
        $renamed = $this->ldapClient()->read($newDn);
        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($newDn));

        self::assertSame(
            $newDn,
            $renamed?->getDn()->toString(),
        );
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

    public function testAnEntryGrowingPastItsSizeLimitIsRefusedAndTheSessionSurvives(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--max-value-bytes=0',
                '--max-entry-bytes=' . EntryLimitSettings::MIN_ENTRY_BYTES,
            ],
        );
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray(
            'cn=growing,dc=foo,dc=bar',
            [
                'objectClass' => [
                    'top',
                    'inetOrgPerson',
                ],
                'cn' => 'growing',
                'sn' => 'Growing',
                'description' => str_repeat(
                    'a',
                    3000,
                ),
            ],
        ));

        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=growing,dc=foo,dc=bar',
                Change::add(
                    'description',
                    str_repeat(
                        'b',
                        EntryLimitSettings::MIN_ENTRY_BYTES,
                    ),
                ),
            ));
            self::fail('A write growing the entry past its size limit should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertCount(
            1,
            $this->ldapClient()->read('cn=growing,dc=foo,dc=bar')?->get('description') ?? [],
        );
    }

    public function testFailedBindsStillLockAnAccountWhoseEntryIsAtItsSizeLimit(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--lockout-policy',
                '--max-value-bytes=0',
                '--max-entry-bytes=' . EntryLimitSettings::MIN_ENTRY_BYTES,
            ],
        );
        $this->fillToTheEntryLimit(
            'cn=user,dc=foo,dc=bar',
            EntryLimitSettings::MIN_ENTRY_BYTES,
        );

        for ($attempt = 0; $attempt < 2; $attempt++) {
            try {
                $this->buildClient('tcp')->bind(
                    'cn=user,dc=foo,dc=bar',
                    'not-the-password',
                );
            } catch (BindException) {
            }
        }

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->buildClient('tcp')->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
    }

    /**
     * An image of the given size, which no syntax check reads past its first bytes.
     */
    private static function photoOf(int $bytes): string
    {
        $header = "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00";

        return $header . str_repeat(
            "\x01",
            $bytes - strlen($header),
        );
    }

    private function restartUnderValidationMode(string $mode): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                "--validation-mode={$mode}",
            ],
        );
        $this->authenticateAdmin();
    }

    /**
     * The result code the request answers, 0 when it succeeds.
     */
    private function codeAnswering(RequestInterface $request): int
    {
        try {
            $this->ldapClient()->send($request);

            return ResultCode::SUCCESS;
        } catch (OperationException $e) {
            return $e->getCode();
        }
    }

    private function photoMatches(string $photo): int
    {
        return $this->ldapClient()->search(
            Operations::search(Filters::equal(
                'jpegPhoto',
                $photo,
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->count();
    }

    private function photosAtLeast(string $photo): int
    {
        return $this->ldapClient()->search(
            Operations::search(Filters::greaterThanOrEqual(
                'jpegPhoto',
                $photo,
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->count();
    }

    /**
     * Grows the entry's description until one more byte would pass the limit, by halving the room left each time.
     */
    private function fillToTheEntryLimit(
        string $dn,
        int $limit,
    ): void {
        $this->authenticateAdmin();
        $low = 0;
        $high = $limit;

        while ($low < $high) {
            $length = intdiv(
                $low + $high + 1,
                2,
            );

            try {
                $this->ldapClient()->send(Operations::modify(
                    $dn,
                    Change::replace(
                        'description',
                        str_repeat(
                            'x',
                            $length,
                        ),
                    ),
                ));
                $low = $length;
            } catch (OperationException) {
                $high = $length - 1;
            }
        }

        // A fill refused at every length, or at none, never found the limit.
        self::assertGreaterThan(
            0,
            $low,
        );
        self::assertLessThan(
            $limit,
            $low,
        );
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
