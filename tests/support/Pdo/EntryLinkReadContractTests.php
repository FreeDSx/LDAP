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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

use function array_map;

/**
 * Which links a store reads along with one entry, by its DN and by its entryUUID.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait EntryLinkReadContractTests
{
    use PdoListFixtureTrait;

    private const MEMBER = 'cn=Alice,dc=example,dc=com';

    private const GROUP = 'cn=Admins,dc=example,dc=com';

    private EntryReader $subject;

    public function test_an_entry_holding_no_links_is_read_by_one_statement(): void
    {
        $this->storeGroup();
        $uuid = $this->uuidOf(self::MEMBER);
        $this->pdo->forget();

        $this->subject->find(new Dn(self::MEMBER));
        $byDn = $this->pdo->runsMatching('');
        $this->pdo->forget();
        $this->subject->findByUuid($uuid);

        self::assertCount(
            1,
            $byDn,
        );
        self::assertCount(
            1,
            $this->pdo->runsMatching(''),
        );
    }

    public function test_an_entry_holding_links_is_read_with_them(): void
    {
        $this->storeGroup();

        self::assertSame(
            [
                [self::MEMBER],
                [self::MEMBER],
            ],
            $this->valuesRead(
                self::GROUP,
                'member',
                new EntryProjection(),
            ),
        );
    }

    public function test_an_entry_holding_no_links_is_read_with_the_entries_linking_to_it(): void
    {
        $this->storeGroup();

        self::assertSame(
            [
                [self::GROUP],
                [self::GROUP],
            ],
            $this->valuesRead(
                self::MEMBER,
                'memberOf',
                new EntryProjection(backlinks: ['memberof']),
            ),
        );
    }

    private function storeGroup(): void
    {
        $this->store(self::MEMBER);
        $this->store(
            self::GROUP,
            new Attribute(
                'objectClass',
                'groupOfNames',
            ),
            new Attribute(
                'member',
                self::MEMBER,
            ),
        );
    }

    private function uuidOf(string $dn): string
    {
        $entry = $this->subject->find(new Dn($dn));
        self::assertNotNull($entry);

        return $entry->getUuidOrFail();
    }

    /**
     * The attribute's values in the entry as read by its DN, then as read by its entryUUID.
     *
     * @return list<array<string>|null>
     */
    private function valuesRead(
        string $dn,
        string $attribute,
        EntryProjection $projection,
    ): array {
        return array_map(
            static fn(?Entry $entry): ?array => $entry?->get($attribute)?->getValues(),
            [
                $this->subject->find(
                    new Dn($dn),
                    $projection,
                ),
                $this->subject->findByUuid(
                    $this->uuidOf($dn),
                    $projection,
                ),
            ],
        );
    }
}
