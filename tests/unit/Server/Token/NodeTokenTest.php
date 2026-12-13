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

namespace Tests\Unit\FreeDSx\Ldap\Server\Token;

use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeTokenTest extends TestCase
{
    public function test_it_is_the_identity_the_token_authenticated(): void
    {
        $node = $this->nodeToken(BindToken::fromDn('cn=edge1,' . ConfigDn::Nodes->value));

        self::assertSame(
            [
                'cn=edge1,' . ConfigDn::Nodes->value,
                'edge1',
            ],
            [
                $node->getResolvedDn()->toString(),
                $node->getNode()->id->toString(),
            ],
        );
    }

    public function test_it_keeps_a_password_change_the_policy_requires(): void
    {
        $token = BindToken::fromDn('cn=edge1,' . ConfigDn::Nodes->value);
        $token->markMustChangePassword();

        self::assertTrue($this->nodeToken($token)->mustChangePassword());
    }

    private function nodeToken(BindToken $token): NodeToken
    {
        $identity = NodeIdentity::fromEntry(NodeFixture::entry());
        self::assertNotNull($identity);

        return NodeToken::of(
            $token,
            $identity,
        );
    }
}
