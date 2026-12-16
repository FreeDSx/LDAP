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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PrimaryPositionTest extends TestCase
{
    public function test_it_reads_the_position_a_sync_cookie_stands_at(): void
    {
        $cookie = (new SyncCookie(
            new ReplicaId('primary'),
            42,
            'content',
            'generation',
        ))->encode();

        self::assertEquals(
            new PrimaryPosition(
                'primary',
                'generation',
                42,
            ),
            PrimaryPosition::fromCookie($cookie),
        );
    }

    #[DataProvider('cookiesNotIssuedHere')]
    public function test_a_cookie_this_server_did_not_issue_names_no_position(?string $cookie): void
    {
        self::assertNull(PrimaryPosition::fromCookie($cookie));
    }

    /**
     * @return array<string, array{?string}>
     */
    public static function cookiesNotIssuedHere(): array
    {
        return [
            'none' => [null],
            'empty' => [''],
            'not base64' => ['%%%'],
            'not ours' => [base64_encode('{"csn":"20260520120000Z"}')],
        ];
    }

    public function test_positions_of_one_journal_compare(): void
    {
        self::assertTrue(
            (new PrimaryPosition(
                'primary',
                'generation',
                1,
            ))->isFromSameJournalAs(new PrimaryPosition(
                'primary',
                'generation',
                9,
            )),
        );
    }

    public function test_a_rebuilt_journal_is_another_journal(): void
    {
        self::assertFalse(
            (new PrimaryPosition(
                'primary',
                'generation',
                1,
            ))->isFromSameJournalAs(new PrimaryPosition(
                'primary',
                'rebuilt',
                1,
            )),
        );
    }

    public function test_another_origin_is_another_journal(): void
    {
        self::assertFalse(
            (new PrimaryPosition(
                'primary',
                'generation',
                1,
            ))->isFromSameJournalAs(new PrimaryPosition(
                'other',
                'generation',
                1,
            )),
        );
    }
}
