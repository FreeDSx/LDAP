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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Setup;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Configuration\Setup\PackedOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class PackedOptionsTest extends TestCase
{
    public function test_the_options_of_a_server_arrive_as_they_were_set(): void
    {
        $options = TestServerOptions::defaults()
            ->setReplicationConfig(TestServerOptions::replicaRole())
            ->setDseVendorName('Example');
        $options->getSchema();

        self::assertEquals(
            $options,
            PackedOptions::unpack(PackedOptions::pack($options)),
        );
    }

    public function test_the_options_of_a_proxy_arrive_as_they_were_set(): void
    {
        $options = new ProxyOptions(
            (new ProxyServerOptions())->setMonitorEnabled(true),
            new ClientOptions(['localhost']),
            useStartTls: true,
        );

        self::assertEquals(
            $options,
            PackedOptions::unpack(PackedOptions::pack($options)),
        );
    }

    public function test_every_setting_that_holds_an_own_object_is_named(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(__DIR__ . '/../../../../resources/setup/own-objects.php');
        $options->runSetupFile();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches(
            '/auditSink \(.+\), configReloader \(.+\), initialSettings\.schemas\.own \(.+\), logger \(.+\), onServerReady \(Closure\)/',
        );

        PackedOptions::pack($options);
    }
}
