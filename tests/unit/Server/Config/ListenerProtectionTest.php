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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ListenerProtectionTest extends TestCase
{
    #[DataProvider('listenerProvider')]
    public function test_it_tells_whether_connections_are_or_can_become_protected(
        NetworkConfig $network,
        bool $tlsAvailable,
        bool $protectsEvery,
        bool $canProtect,
    ): void {
        $protection = new ListenerProtection(
            $network,
            $tlsAvailable,
        );

        self::assertSame(
            [$protectsEvery, $canProtect],
            [$protection->protectsEveryConnection(), $protection->canProtectConnections()],
        );
    }

    /**
     * @return iterable<string, array{NetworkConfig, bool, bool, bool}>
     */
    public static function listenerProvider(): iterable
    {
        yield 'plain TCP' => [
            (new NetworkConfig())->setTransport('tcp'),
            true,
            false,
            false,
        ];
        yield 'LDAPS' => [
            (new NetworkConfig())->setUseSsl(true),
            true,
            true,
            true,
        ];
        yield 'a unix socket' => [
            (new NetworkConfig())->setTransport('unix'),
            false,
            true,
            true,
        ];
        yield 'a StartTLS certificate' => [
            (new NetworkConfig())->setSslCert('/etc/ldap/server.pem'),
            true,
            false,
            true,
        ];
        yield 'a StartTLS certificate without the TLS extension' => [
            (new NetworkConfig())->setSslCert('/etc/ldap/server.pem'),
            false,
            false,
            false,
        ];
    }
}
