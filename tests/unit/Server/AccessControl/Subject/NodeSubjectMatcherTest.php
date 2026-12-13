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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeSubjectMatcherTest extends TestCase
{
    #[DataProvider('tokenProvider')]
    public function test_it_matches_only_the_node_with_its_id(
        TokenInterface $token,
        bool $matches,
    ): void {
        self::assertSame(
            $matches,
            Subject::node('Edge1')->matches(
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
        yield 'that node in another case' => [
            NodeFixture::token(NodeFixture::entry('edge1')),
            true,
        ];
        yield 'that node in any role' => [
            NodeFixture::token(NodeFixture::entry(
                'edge1',
                NodeRole::ReadWrite,
            )),
            true,
        ];
        yield 'another node' => [
            NodeFixture::token(NodeFixture::entry('edge2')),
            false,
        ];
        yield 'a user named like the node' => [
            BindToken::fromDn('cn=edge1,' . ConfigDn::Nodes->value),
            false,
        ];
    }

    public function test_an_invalid_node_id_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Subject::node('edge 1');
    }
}
