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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\ObjectClassType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryStoreReader;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class MemoryStoreReaderTest extends TestCase
{
    public function test_a_reader_reads_the_stores_links_under_its_own_back_link_names(): void
    {
        $storage = Container::forServer(self::teamsReversedBy('teamOf'))->get(InMemoryStorage::class);
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice']],
        )));
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=team,dc=ex,dc=com',
            ['objectClass' => ['team'], 'cn' => ['team'], 'teamMember' => ['cn=alice,dc=ex,dc=com']],
        )));
        $reader = Container::forServer(
            self::teamsReversedBy('memberOfTeam'),
            [InMemoryStorage::class => $storage],
        )->get(MemoryStoreReader::class);

        self::assertSame(
            [
                ['cn=team,dc=ex,dc=com'],
                ['cn=team,dc=ex,dc=com'],
            ],
            [
                $reader->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOfTeam',
                ),
                $reader->find(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    new EntryProjection(backlinks: ['memberofteam']),
                )?->get('memberOfTeam')?->getValues(),
            ],
        );
    }

    private static function teamsReversedBy(string $backlink): ServerOptions
    {
        return TestServerOptions::unvalidated(
            FixedSchemaSource::withObjectClasses(
                [
                    new ObjectClass(
                        '1.3.6.1.4.1.99999.13.7',
                        ['team'],
                        ObjectClassType::StructuralClass,
                        ['2.5.6.0'],
                        must: ['cn'],
                        may: ['teamMember'],
                    ),
                ],
                new AttributeType(
                    '1.3.6.1.4.1.99999.13.6',
                    ['teamMember'],
                    equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
                    syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
                    extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
                ),
                new AttributeType(
                    '1.3.6.1.4.1.99999.13.' . ($backlink === 'teamOf' ? '5' : '8'),
                    [$backlink],
                    equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
                    syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
                    noUserModification: true,
                    usage: AttributeUsage::DsaOperation,
                    extensions: [AttributeType::EXTENSION_LINKED_BY => ['teamMember']],
                ),
            ),
        );
    }
}
