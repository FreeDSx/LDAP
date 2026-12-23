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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Credential\Bind;

use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

use function hex2bin;

final class RotatableBindTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const CONFIGURED = 'a-replica-secret-long-enough-for-a-node';

    private const NONCE = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

    private const DERIVED = '0029af89b0148bc90c37dd42b9f84567625d371341b199bca5bbcf8ede7d9467';

    #[DataProvider('rotatableProvider')]
    public function test_a_password_bind_as_its_own_node_is_copied_with_the_derived_password(BindRequest $configured): void
    {
        $subject = RotatableBind::from(
            $configured,
            NodeFixture::ownNode(),
        );
        $derived = $subject?->derivedFrom((string) hex2bin(self::NONCE));

        self::assertInstanceOf(
            $configured::class,
            $derived,
        );
        self::assertSame(
            [
                self::NODE_DN,
                self::DERIVED,
                self::CONFIGURED,
            ],
            [
                self::identityOf($derived),
                self::passwordOf($derived),
                self::passwordOf($configured),
            ],
        );
    }

    /**
     * @return iterable<string, array{BindRequest}>
     */
    public static function rotatableProvider(): iterable
    {
        yield 'simple' => [Operations::bind(
            self::NODE_DN,
            self::CONFIGURED,
        )];
        yield 'PLAIN' => [self::plain()];
        yield 'SCRAM-SHA-256' => [Operations::bindSasl(
            (new ScramOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::CONFIGURED),
            MechanismName::SCRAM_SHA256,
        )];
    }

    #[DataProvider('notRotatableProvider')]
    public function test_any_other_bind_cannot_rotate(?BindRequest $configured): void
    {
        self::assertNull(RotatableBind::from(
            $configured,
            NodeFixture::ownNode(),
        ));
    }

    /**
     * @return iterable<string, array{?BindRequest}>
     */
    public static function notRotatableProvider(): iterable
    {
        yield 'none' => [null];
        yield 'anonymous' => [Operations::bindAnonymously()];
        yield 'a certificate' => [Operations::bindSasl(mechanism: MechanismName::EXTERNAL)];
        yield 'another node' => [Operations::bind(
            'cn=edge2,' . ConfigDn::Nodes->value,
            self::CONFIGURED,
        )];
        yield 'PLAIN acting as another identity' => [self::plain('dn:cn=user,dc=foo,dc=bar')];
        yield 'a mechanism nodes cannot use' => [Operations::bindSasl(
            (new ScramOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::CONFIGURED),
            MechanismName::SCRAM_SHA512,
        )];
        yield 'a mechanism left to the client to select' => [Operations::bindSasl((new ScramOptions())
            ->setUsername(self::NODE_DN)
            ->setPassword(self::CONFIGURED))];
    }

    private static function plain(?string $authzId = null): SaslBindRequest
    {
        $options = (new PlainOptions())
            ->setUsername(self::NODE_DN)
            ->setPassword(self::CONFIGURED);

        if ($authzId !== null) {
            $options->setAuthzId($authzId);
        }

        return Operations::bindSasl(
            $options,
            MechanismName::PLAIN,
        );
    }

    private static function identityOf(BindRequest $bind): ?string
    {
        return $bind instanceof SimpleBindRequest
            ? $bind->getUsername()
            : self::optionsOf($bind)?->getUsername();
    }

    private static function passwordOf(BindRequest $bind): ?string
    {
        return $bind instanceof SimpleBindRequest
            ? $bind->getPassword()
            : self::optionsOf($bind)?->getPassword();
    }

    private static function optionsOf(BindRequest $bind): PlainOptions|ScramOptions|null
    {
        $options = $bind instanceof SaslBindRequest
            ? $bind->getOptions()
            : null;

        return $options instanceof PlainOptions || $options instanceof ScramOptions
            ? $options
            : null;
    }
}
