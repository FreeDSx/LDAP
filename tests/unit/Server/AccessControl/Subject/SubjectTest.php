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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Subject\DnSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\NodeToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class SubjectTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private NodeToken $replica;

    private NodeToken $writable;

    protected function setUp(): void
    {
        $this->replica = NodeFixture::token(NodeFixture::entry());
        $this->writable = NodeFixture::token(NodeFixture::entry(role: NodeRole::ReadWrite));
    }

    #[DataProvider('userSubjectProvider')]
    public function test_a_subject_for_users_matches_no_registered_node(SubjectMatcherInterface $subject): void
    {
        $target = new Dn(self::NODE_DN);

        self::assertSame(
            [false, false],
            [
                $subject->matches(
                    $this->replica,
                    $target,
                ),
                $subject->matches(
                    $this->writable,
                    $target,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{SubjectMatcherInterface}>
     */
    public static function userSubjectProvider(): iterable
    {
        yield 'anyone' => [Subject::anyone()];
        yield 'anonymous' => [Subject::anonymous()];
        yield 'authenticated' => [Subject::authenticated()];
        yield 'self on its own entry' => [Subject::self()];
        yield 'the DN of the node' => [new DnSubjectMatcher(self::NODE_DN)];
        yield 'a subtree of every DN' => [Subject::dnSubtree('')];
        yield 'a group that cannot be read' => [Subject::group('cn=staff,dc=foo,dc=bar')];
    }

    #[DataProvider('nodeDnProvider')]
    public function test_a_dn_only_nodes_bind_as_is_refused(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        Subject::dn($dn);
    }

    #[DataProvider('nodeDnProvider')]
    public function test_a_subtree_only_nodes_bind_beneath_is_refused(string $dn): void
    {
        $this->expectException(InvalidArgumentException::class);

        Subject::dnSubtree($dn);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeDnProvider(): iterable
    {
        yield 'a node' => [self::NODE_DN];
        yield 'a node in another case' => ['CN=Edge1,CN=Nodes,CN=Shared'];
        yield 'the nodes container' => [ConfigDn::Nodes->value];
        yield 'the shared configuration' => [ConfigDn::Shared->value];
    }
}
