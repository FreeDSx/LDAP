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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\Requirement\FiberRoleRequirement;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class FiberRoleRequirementTest extends TestCase
{
    /**
     * @return array<string, array{ServerListenerOptionsInterface, string}>
     */
    public static function unsupportedRoleProvider(): array
    {
        return [
            'proxy' => [new ProxyServerOptions(), 'The Fiber runner cannot run a proxy.'],
            'replica' => [
                TestServerOptions::replicaOn(PdoConfig::forSqlite('/var/lib/ldap.sqlite')),
                'The Fiber runner cannot run a replica.',
            ],
        ];
    }

    #[DataProvider('unsupportedRoleProvider')]
    public function test_a_server_that_connects_to_another_is_refused(
        ServerListenerOptionsInterface $options,
        string $expectedMessage,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($expectedMessage);

        (new FiberRoleRequirement($options))->assertMet();
    }

    public function test_a_directory_server_is_met(): void
    {
        $this->expectNotToPerformAssertions();

        (new FiberRoleRequirement(TestServerOptions::defaults()))->assertMet();
    }
}
