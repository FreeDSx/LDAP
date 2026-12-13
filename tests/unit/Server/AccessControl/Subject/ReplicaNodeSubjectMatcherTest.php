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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Subject;

use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class ReplicaNodeSubjectMatcherTest extends TestCase
{
    #[DataProvider('tokenProvider')]
    public function test_it_matches_only_a_read_only_node(
        TokenInterface $token,
        bool $matches,
    ): void {
        self::assertSame(
            $matches,
            Subject::replicaNodes()->matches(
                $token,
                null,
            ),
        );
    }

    /**
     * @return iterable<string, array{TokenInterface, bool}>
     */
    public static function tokenProvider(): iterable
    {
        yield 'a read-only node' => [
            NodeFixture::token(NodeFixture::entry(
                'edge1',
                NodeRole::ReadOnly,
            )),
            true,
        ];
        yield 'a read-write node' => [
            NodeFixture::token(NodeFixture::entry(
                'main1',
                NodeRole::ReadWrite,
            )),
            false,
        ];
        yield 'a user named like a node' => [
            BindToken::fromDn('cn=edge1,' . ConfigDn::Nodes->value),
            false,
        ];
        yield 'anonymous' => [
            new AnonToken(),
            false,
        ];
    }
}
