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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;
use PHPUnit\Framework\TestCase;

use function array_keys;
use function sort;

final class CredentialMemberSetsTest extends TestCase
{
    private const ALICE = 'aaaaaaaa-0000-4000-8000-000000000001';

    private const BOB = 'aaaaaaaa-0000-4000-8000-000000000002';

    private const CAROL = 'aaaaaaaa-0000-4000-8000-000000000003';

    public function test_whoever_joined_or_left_any_kind_of_group_has_changed(): void
    {
        $old = new CredentialMemberSets(
            denied: [self::ALICE => true],
            allowed: [self::CAROL => true],
        );
        $new = new CredentialMemberSets(
            denied: [self::BOB => true],
            allowed: [self::CAROL => true],
        );

        self::assertSame(
            [self::ALICE, self::BOB],
            $this->changed(
                $new,
                $old,
            ),
        );
    }

    public function test_a_move_from_one_kind_of_group_to_another_has_changed(): void
    {
        $old = new CredentialMemberSets(allowed: [self::ALICE => true]);
        $new = new CredentialMemberSets(administrators: [self::ALICE => true]);

        self::assertSame(
            [self::ALICE],
            $this->changed(
                $new,
                $old,
            ),
        );
    }

    public function test_the_same_members_have_not_changed(): void
    {
        $sets = new CredentialMemberSets(
            denied: [self::ALICE => true],
            administrators: [self::BOB => true],
        );

        self::assertSame(
            [],
            $this->changed(
                $sets,
                $sets,
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function changed(
        CredentialMemberSets $new,
        CredentialMemberSets $old,
    ): array {
        $changed = array_keys($new->changedFrom($old));
        sort($changed);

        return $changed;
    }
}
