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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\StoredEntryIds;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class EntryLinkWriterTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private const ADMINS = 'cn=Admins,dc=example,dc=com';

    private const BOB = 'cn=Bob,dc=example,dc=com';

    private const ALICE = 'cn=Alice,dc=example,dc=com';

    private const CAROL = 'cn=Carol,dc=example,dc=com';

    private EntryLinkWriter $subject;

    private WriteEntryInterface $storage;

    private LinkedAttributes $linked;

    private PdoConnection $connection;

    private PendingLinkWriter $pending;

    protected function setUp(): void
    {
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::sqlite()));
        $this->subject = $container->get(EntryLinkWriter::class);
        $this->storage = $container->get(WriteEntryInterface::class);
        $this->linked = $container->get(LinkedAttributes::class);
        $this->connection = $container->get(PdoConnection::class);
        $this->pending = $container->get(PendingLinkWriter::class);

        $container->get(LdapImporter::class)->importEntries([
            Entry::fromArray(
                self::BASE,
                ['dc' => ['example']],
            ),
            Entry::fromArray(
                self::BOB,
                [
                    'objectClass' => ['person'],
                    'cn' => ['Bob'],
                    'sn' => ['Bob'],
                ],
            ),
            Entry::fromArray(
                self::ALICE,
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Alice'],
                ],
            ),
            Entry::fromArray(
                self::ADMINS,
                [
                    'objectClass' => ['groupOfNames'],
                    'cn' => ['Admins'],
                    'member' => [self::BOB, self::ALICE],
                ],
            ),
        ]);
    }

    public function test_a_held_value_is_found_past_the_first_statement_of_values(): void
    {
        $asked = [];

        for ($i = 0; $i < 1200; $i++) {
            $asked[] = $i === 1100
                ? 'CN=Bob, DC=example, DC=com'
                : "cn=nobody{$i}," . self::BASE;
        }

        self::assertSame(
            ['CN=Bob, DC=example, DC=com'],
            $this->subject->heldLinkValues(
                new Dn(self::ADMINS),
                'member',
                $this->askedMembers($asked),
            ),
        );
    }

    public function test_a_renamed_target_is_held_under_its_new_dn_and_not_its_old_one(): void
    {
        $this->storage->renameSubtree(
            new Dn(self::BOB),
            new Dn('cn=Robert,' . self::BASE),
        );

        self::assertSame(
            [['cn=Robert,' . self::BASE], []],
            [
                $this->subject->heldLinkValues(
                    new Dn(self::ADMINS),
                    'member',
                    $this->askedMembers(['cn=Robert,' . self::BASE]),
                ),
                $this->subject->heldLinkValues(
                    new Dn(self::ADMINS),
                    'member',
                    $this->askedMembers([self::BOB]),
                ),
            ],
        );
    }

    public function test_a_value_the_owner_does_not_link_is_not_held(): void
    {
        self::assertSame(
            [],
            $this->subject->heldLinkValues(
                new Dn(self::ADMINS),
                'member',
                $this->askedMembers(['cn=Carol,' . self::BASE]),
            ),
        );
    }

    public function test_a_value_linked_under_a_tagged_description_is_held_under_it_alone(): void
    {
        $this->subject->restate(
            $this->entryIdOf(self::ADMINS),
            [
                'member' => [self::BOB],
                'member;lang-en' => [self::ALICE],
            ],
            ['member' => true],
        );

        self::assertSame(
            [[], [self::ALICE]],
            [
                $this->heldUnder(
                    'member',
                    [self::ALICE],
                ),
                $this->heldUnder(
                    'Member;Lang-EN',
                    [self::ALICE],
                ),
            ],
        );
    }

    public function test_restating_without_a_tagged_description_unlinks_only_its_values(): void
    {
        $ownerId = $this->entryIdOf(self::ADMINS);
        $this->subject->restate(
            $ownerId,
            [
                'member' => [self::BOB, self::ALICE],
                'member;lang-en' => [self::ALICE],
            ],
            ['member' => true],
        );
        $this->subject->restate(
            $ownerId,
            ['member' => [self::BOB, self::ALICE]],
            ['member' => true],
        );

        self::assertSame(
            [[self::BOB, self::ALICE], []],
            [
                $this->heldUnder(
                    'member',
                    [self::BOB, self::ALICE],
                ),
                $this->heldUnder(
                    'member;lang-en',
                    [self::ALICE],
                ),
            ],
        );
    }

    public function test_a_tagged_value_naming_an_absent_entry_is_linked_under_its_description_once_it_is_stored(): void
    {
        $this->subject->restate(
            $this->entryIdOf(self::ADMINS),
            ['member;lang-en' => [self::CAROL]],
            ['member' => true],
        );
        $unresolved = $this->pending->unresolvedReferences(new Dn(self::ADMINS));

        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            self::CAROL,
            [
                'objectClass' => ['person'],
                'cn' => ['Carol'],
                'sn' => ['Carol'],
            ],
        )));

        self::assertSame(
            [['member;lang-en'], [self::CAROL]],
            [
                $unresolved,
                $this->heldUnder(
                    'member;lang-en',
                    [self::CAROL],
                ),
            ],
        );
    }

    /**
     * @param list<string> $values
     */
    private function askedMembers(array $values): AskedLinks
    {
        return $this->linked->askedLinks(
            'member',
            $values,
        );
    }

    /**
     * @param list<string> $values
     *
     * @return list<string>
     */
    private function heldUnder(
        string $description,
        array $values,
    ): array {
        return $this->subject->heldLinkValues(
            new Dn(self::ADMINS),
            $description,
            $this->askedMembers($values),
        );
    }

    private function entryIdOf(string $dn): int
    {
        return StoredEntryIds::of(
            $this->connection,
            $dn,
        );
    }
}
