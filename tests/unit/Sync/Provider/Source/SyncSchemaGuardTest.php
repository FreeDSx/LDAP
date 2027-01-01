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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Source;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncIdSet;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Sync\Provider\Source\SyncSchemaGuard;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function array_slice;
use function count;
use function iterator_to_array;
use function range;
use function str_repeat;

final class SyncSchemaGuardTest extends TestCase
{
    /**
     * @var list<LdapMessageResponse>
     */
    private array $read = [];

    private int $checks = 0;

    private bool $isChanged = false;

    private SyncSchemaGuard $subject;

    protected function setUp(): void
    {
        $current = $this->createStub(CurrentSchemaGuard::class);
        $current
            ->method('assertCurrent')
            ->willReturnCallback(function (): void {
                $this->checks++;

                if ($this->isChanged) {
                    throw new OutdatedSchemaException();
                }
            });

        $this->subject = new SyncSchemaGuard(
            new ResolvedSchema(
                new Schema(),
                new DateTimeImmutable('2027-01-01T10:00:00Z'),
            ),
            $current,
        );
    }

    /**
     * @param list<LdapMessageResponse> $messages
     */
    #[DataProvider('messagesProvider')]
    public function test_everything_is_sent_in_order_after_a_check_that_entries_share(
        array $messages,
        int $checks,
    ): void {
        self::assertSame(
            [$messages, $checks],
            [
                $this->sentFrom($messages),
                $this->checks,
            ],
        );
    }

    /**
     * @return array<string, array{list<LdapMessageResponse>, int}>
     */
    public static function messagesProvider(): array
    {
        return [
            'entries and the message after them' => [
                [
                    ...self::entries(3),
                    self::cookie(),
                ],
                1,
            ],
            'more entries than one check covers' => [
                [
                    ...self::entries(65),
                    self::cookie(),
                ],
                2,
            ],
            'no entries' => [
                [
                    self::deletes(),
                    self::cookie(),
                ],
                2,
            ],
        ];
    }

    #[DataProvider('messagesWithoutEntriesProvider')]
    public function test_a_message_made_while_the_schema_changed_is_not_sent(LdapMessageResponse $message): void
    {
        $this->isChanged = true;

        $this->expectException(OutdatedSchemaException::class);

        $this->subject
            ->checked([$message])
            ->current();
    }

    /**
     * @return array<string, array{LdapMessageResponse}>
     */
    public static function messagesWithoutEntriesProvider(): array
    {
        return [
            'deletes sent together' => [self::deletes()],
            'a cookie' => [self::cookie()],
        ];
    }

    public function test_entries_read_while_the_schema_changed_are_not_sent(): void
    {
        $sent = [];

        try {
            foreach ($this->subject->checked($this->entriesAroundAChange()) as $message) {
                $sent[] = $message;
            }
            self::fail('The sync was expected to end.');
        } catch (OutdatedSchemaException) {
            self::assertSame(
                [
                    66,
                    array_slice(
                        $this->read,
                        0,
                        64,
                    ),
                ],
                [
                    count($this->read),
                    $sent,
                ],
            );
        }
    }

    public function test_entries_of_a_sync_that_ends_without_a_message_are_not_sent(): void
    {
        self::assertSame(
            [],
            $this->sentFrom(self::entries(2)),
        );
    }

    /**
     * @param list<LdapMessageResponse> $messages
     *
     * @return list<LdapMessageResponse>
     */
    private function sentFrom(array $messages): array
    {
        return iterator_to_array(
            $this->subject->checked($messages),
            preserve_keys: false,
        );
    }

    /**
     * @return Generator<LdapMessageResponse>
     */
    private function entriesAroundAChange(): Generator
    {
        foreach ([...self::entries(65), self::cookie()] as $position => $message) {
            $this->isChanged = $position >= 64;
            $this->read[] = $message;

            yield $message;
        }
    }

    /**
     * @return list<LdapMessageResponse>
     */
    private static function entries(int $count): array
    {
        return array_map(
            static fn(int $number): LdapMessageResponse => new LdapMessageResponse(
                1,
                new SearchResultEntry(Entry::create("cn=$number,dc=foo,dc=bar")),
            ),
            range(
                1,
                $count,
            ),
        );
    }

    private static function deletes(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SyncIdSet(
                [str_repeat(
                    'a',
                    16,
                )],
                refreshDeletes: true,
            ),
        );
    }

    private static function cookie(): LdapMessageResponse
    {
        return new LdapMessageResponse(
            1,
            new SyncNewCookie('cookie'),
        );
    }
}
