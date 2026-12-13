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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ServerOwnedLinkTargetsTest extends TestCase
{
    private ServerOwnedLinkTargets $subject;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load();
        $this->subject = new ServerOwnedLinkTargets(
            NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
            new LinkedAttributes($schema),
            new AttributeTypeSpelling($schema),
        );
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function targetProvider(): iterable
    {
        yield 'the configuration root' => [
            'member',
            ConfigDn::Root->value,
            true,
        ];
        yield 'an entry beneath it' => [
            'member',
            ConfigDn::Manager->value,
            true,
        ];
        yield 'an entry spelled in another case' => [
            'member',
            'CN=Manager,CN=Config',
            true,
        ];
        yield 'an entry spelled with a type alias' => [
            'member',
            'commonName=manager,commonName=config',
            true,
        ];
        yield 'an entry spelled with a type OID' => [
            'member',
            '2.5.4.3=manager,2.5.4.3=config',
            true,
        ];
        yield 'an entry spelled with a hex escape' => [
            'member',
            'cn=manager,cn=\63onfig',
            true,
        ];
        yield 'an entry spelled in full-width letters' => [
            'member',
            "cn=manager,cn=\u{FF43}\u{FF4F}\u{FF4E}\u{FF46}\u{FF49}\u{FF47}",
            true,
        ];
        yield 'an entry spelled with a control character preparation removes' => [
            'member',
            "cn=manager,cn=con\x01fig",
            true,
        ];
        yield 'the shared root' => [
            'member',
            ConfigDn::Shared->value,
            true,
        ];
        yield 'a node beneath the shared root' => [
            'member',
            'cn=edge1,' . ConfigDn::Nodes->value,
            true,
        ];
        yield 'a shared entry spelled with a type alias' => [
            'member',
            'commonName=limits,commonName=shared',
            true,
        ];
        yield 'a shared entry spelled with a type OID' => [
            'member',
            '2.5.4.3=limits,2.5.4.3=shared',
            true,
        ];
        yield 'a shared entry spelled with a hex escape' => [
            'member',
            'cn=limits,cn=\73hared',
            true,
        ];
        yield 'a shared entry spelled in full-width letters' => [
            'member',
            "cn=limits,cn=\u{FF53}\u{FF48}\u{FF41}\u{FF52}\u{FF45}\u{FF44}",
            true,
        ];
        yield 'a value carrying a uid' => [
            'uniqueMember',
            "cn=manager,cn=config#'0101'B",
            true,
        ];
        yield 'an entry in the directory' => [
            'member',
            'cn=alice,dc=example,dc=com',
            false,
        ];
        yield 'a root that only starts like it' => [
            'member',
            'cn=configx',
            false,
        ];
        yield 'an entry naming it below the directory' => [
            'member',
            'cn=x,cn=config,dc=example,dc=com',
            false,
        ];
        yield 'a root that only starts like the shared root' => [
            'member',
            'cn=sharedx',
            false,
        ];
        yield 'a group whose name merely mentions it' => [
            'member',
            'cn=Shared Mailboxes,dc=example,dc=com',
            false,
        ];
        yield 'a value that is no DN' => [
            'member',
            'not a dn',
            false,
        ];
    }

    #[DataProvider('targetProvider')]
    public function test_it_tells_whether_a_linked_value_names_a_server_owned_entry(
        string $attribute,
        string $value,
        bool $isServerOwned,
    ): void {
        self::assertSame(
            $isServerOwned,
            $this->subject->isServerOwned(
                $attribute,
                $value,
            ),
        );
    }
}
