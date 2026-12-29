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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorGroupMembers;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AdministratorGroupMembersTest extends TestCase
{
    private const ADMINS_DN = 'cn=admins,ou=groups,dc=foo,dc=bar';

    private const OPERATORS_DN = 'cn=operators,ou=teams,dc=foo,dc=bar';

    private Schema $schema;

    private AdministratorGroupMembers $subject;

    protected function setUp(): void
    {
        $options = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(new AttributeType(
                '1.3.6.1.4.1.99999.1',
                ['bossMember'],
                equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
                syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
                superTypeOid: AttributeTypeOid::OID_MEMBER,
            )),
        );
        $this->schema = $options->getSchema();
        $this->subject = $this->membersIn(
            EntryFixture::inMemoryStorageOn(
                $options,
                self::group(
                    self::ADMINS_DN,
                    [
                        'member' => [
                            self::OPERATORS_DN,
                            '2.5.4.3=boss,ou=managers,dc=foo,dc=bar',
                        ],
                        'member;x-tagged' => ['cn=tagged,ou=tagged,dc=foo,dc=bar'],
                        'bossMember' => ['cn=chief,ou=chiefs,dc=foo,dc=bar'],
                        'seeAlso' => ['cn=other,ou=others,dc=foo,dc=bar'],
                    ],
                ),
                self::group(
                    self::OPERATORS_DN,
                    [
                        'member' => [
                            self::ADMINS_DN,
                            'cn=alice,ou=people,dc=foo,dc=bar',
                        ],
                    ],
                ),
            ),
        );
    }

    #[DataProvider('baseProvider')]
    public function test_it_finds_a_member_at_or_beneath_a_base(
        string $base,
        bool $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->areWithin(
                [new Dn(self::ADMINS_DN)],
                new Dn($base),
            ),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function baseProvider(): iterable
    {
        yield 'the container of a member spelled by OID' => [
            'ou=managers,dc=foo,dc=bar',
            true,
        ];
        yield 'the container of a tagged member' => [
            'ou=tagged,dc=foo,dc=bar',
            true,
        ];
        yield 'the container of a member under a subtype' => [
            'ou=chiefs,dc=foo,dc=bar',
            true,
        ];
        yield 'the container of an entry named by another attribute' => [
            'ou=others,dc=foo,dc=bar',
            false,
        ];
        yield 'the container of a nested group' => [
            'ou=teams,dc=foo,dc=bar',
            true,
        ];
        yield 'the container of a member of a nested group' => [
            'OU=People, DC=foo, DC=bar',
            true,
        ];
        yield 'a member' => [
            'cn=alice,ou=people,dc=foo,dc=bar',
            true,
        ];
        yield 'a container whose name only ends alike' => [
            'ou=ple,dc=foo,dc=bar',
            false,
        ];
        yield 'an entry beneath a member' => [
            'cn=device,cn=alice,ou=people,dc=foo,dc=bar',
            false,
        ];
        yield 'another container' => [
            'ou=contractors,dc=foo,dc=bar',
            false,
        ];
    }

    public function test_it_checks_every_base(): void
    {
        self::assertTrue($this->subject->areWithin(
            [new Dn(self::ADMINS_DN)],
            new Dn('ou=contractors,dc=foo,dc=bar'),
            new Dn('ou=people,dc=foo,dc=bar'),
        ));
    }

    public function test_a_group_that_does_not_exist_has_no_members(): void
    {
        self::assertFalse($this->subject->areWithin(
            [new Dn('cn=missing,dc=foo,dc=bar')],
            new Dn('dc=foo,dc=bar'),
        ));
    }

    public function test_it_reads_every_member_of_a_group(): void
    {
        $storage = $this->createMock(ReadEntryInterface::class);
        $storage
            ->expects($this->once())
            ->method('find')
            ->with(
                self::anything(),
                self::callback(static fn(EntryProjection $projection): bool => $projection->linkCap === null),
            )
            ->willReturn(null);

        $this->membersIn($storage)->areWithin(
            [new Dn(self::ADMINS_DN)],
            new Dn('ou=people,dc=foo,dc=bar'),
        );
    }

    private function membersIn(ReadEntryInterface $storage): AdministratorGroupMembers
    {
        return new AdministratorGroupMembers(
            $storage,
            $this->schema,
            new AttributeTypeSpelling($this->schema),
        );
    }

    /**
     * @param array<string, list<string>> $members
     */
    private static function group(
        string $dn,
        array $members,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['groupOfNames'],
                ...$members,
            ],
        );
    }
}
