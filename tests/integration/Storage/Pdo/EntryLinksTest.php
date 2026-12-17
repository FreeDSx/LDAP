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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Option;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkWindow;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\StoredEntryIds;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class EntryLinksTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private const ADMINS = 'cn=Admins,dc=example,dc=com';

    private const STAFF = 'cn=Staff,dc=example,dc=com';

    private const ALICE = 'cn=Alice,dc=example,dc=com';

    private const BOB = 'cn=Bob,dc=example,dc=com';

    private EntryLinks $subject;

    private EntryLinkWriter $links;

    private PdoConnection $connection;

    private LinkedAttributes $linked;

    protected function setUp(): void
    {
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::sqlite()));
        $this->subject = $container->get(EntryLinks::class);
        $this->links = $container->get(EntryLinkWriter::class);
        $this->connection = $container->get(PdoConnection::class);
        $this->linked = $container->get(LinkedAttributes::class);

        $container->get(LdapImporter::class)->importEntries([
            Entry::fromArray(
                self::BASE,
                ['dc' => ['example']],
            ),
            $this->person('Alice'),
            $this->person('Bob'),
            $this->group(
                'Admins',
                self::ALICE,
                self::BOB,
            ),
            $this->group(
                'Staff',
                self::BOB,
            ),
        ]);
    }

    public function test_every_value_a_linked_attribute_holds_is_read(): void
    {
        self::assertEqualsCanonicalizing(
            [self::ALICE, self::BOB],
            $this->subject->linkValues(
                new Dn(self::ADMINS),
                'member',
            ),
        );
    }

    public function test_every_entry_naming_a_backlink_is_read(): void
    {
        self::assertEqualsCanonicalizing(
            [self::ADMINS, self::STAFF],
            $this->subject->linkValues(
                new Dn('CN=Bob, DC=example, DC=com'),
                'memberOf',
            ),
        );
    }

    public function test_an_entry_named_by_no_link_reads_no_backlink(): void
    {
        self::assertSame(
            [],
            $this->subject->linkValues(
                new Dn(self::BASE),
                'memberOf',
            ),
        );
    }

    public function test_a_slice_of_an_attribute_leaves_its_tagged_description_whole(): void
    {
        $ownerId = StoredEntryIds::of(
            $this->connection,
            self::ADMINS,
        );
        $this->links->restate(
            $ownerId,
            ['member;lang-en' => [self::ALICE]],
            ['member' => true],
        );
        $window = LinkWindow::fromOption(new Option('range=0-0'));
        self::assertNotNull($window);

        self::assertSame(
            ['member;lang-en' => [self::ALICE]],
            $this->subject->forEntry(
                $ownerId,
                new EntryProjection(windows: ['member' => $window]),
            ),
        );
    }

    public function test_a_tagged_description_answers_for_every_description_carrying_its_options(): void
    {
        $this->links->restate(
            StoredEntryIds::of(
                $this->connection,
                self::ADMINS,
            ),
            [
                'member' => [self::ALICE],
                'member;lang-en;x-foo' => [self::BOB],
            ],
            ['member' => true],
        );
        $owner = new Dn(self::ADMINS);

        self::assertSame(
            [
                'every value' => [self::BOB],
                'the values asked' => [self::BOB],
                'any value' => self::BOB,
                'another option' => null,
            ],
            [
                'every value' => $this->subject->linkValues(
                    $owner,
                    'member;LANG-EN',
                ),
                'the values asked' => $this->subject->heldLinkValues(
                    $owner,
                    'member;lang-en',
                    $this->linked->askedLinks(
                        'member',
                        [self::ALICE, self::BOB],
                    ),
                ),
                'any value' => $this->subject->anyLinkValue(
                    $owner,
                    'member;lang-en',
                ),
                'another option' => $this->subject->anyLinkValue(
                    $owner,
                    'member;lang-de',
                ),
            ],
        );
    }

    public function test_a_slice_of_a_tagged_description_is_named_for_it(): void
    {
        $ownerId = StoredEntryIds::of(
            $this->connection,
            self::ADMINS,
        );
        $this->links->restate(
            $ownerId,
            [
                'member' => [self::ALICE],
                'member;lang-en' => [self::ALICE, self::BOB],
            ],
            ['member' => true],
        );
        $window = LinkWindow::fromOption(new Option('range=0-0'));
        self::assertNotNull($window);

        $links = $this->subject->forEntry(
            $ownerId,
            new EntryProjection(windows: ['member;lang-en' => $window]),
        );
        ksort($links);

        self::assertSame(
            [
                'member',
                'member;lang-en;range=0-0',
            ],
            array_keys($links),
        );
    }

    private function person(string $name): Entry
    {
        return Entry::fromArray(
            "cn={$name}," . self::BASE,
            [
                'objectClass' => ['person'],
                'cn' => [$name],
                'sn' => [$name],
            ],
        );
    }

    private function group(
        string $name,
        string ...$members,
    ): Entry {
        return Entry::fromArray(
            "cn={$name}," . self::BASE,
            [
                'objectClass' => ['groupOfNames'],
                'cn' => [$name],
                'member' => $members,
            ],
        );
    }
}
