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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\LdapProxyServer;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SetupFileTest extends TestCase
{
    private const FILES = __DIR__ . '/../../../../resources/setup/';

    public function test_a_server_gets_the_objects_its_setup_file_sets(): void
    {
        $server = new LdapServer(TestServerOptions::defaults()->setSetupFile(self::FILES . 'own-objects.php'));

        self::assertInstanceOf(
            RecordingLogger::class,
            $server->getOptions()->getLogger(),
        );
        self::assertSame(
            realpath(self::FILES . 'own-objects.php'),
            $server->getOptions()->getSetupFile(),
        );
    }

    public function test_a_proxy_gets_the_objects_its_setup_file_sets(): void
    {
        $options = (new ProxyOptions(new ProxyServerOptions()))->setSetupFile(self::FILES . 'own-objects.php');

        $server = new LdapProxyServer($options);

        self::assertInstanceOf(
            RecordingLogger::class,
            $server->getOptions()->getServerOptions()->getLogger(),
        );
    }

    public function test_a_copy_of_options_that_are_set_up_keeps_their_objects(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(self::FILES . 'own-objects.php');
        new LdapServer($options);

        $server = new LdapServer(clone $options);

        self::assertSame(
            $options->getLogger(),
            $server->getOptions()->getLogger(),
        );
    }

    public function test_each_copy_of_options_that_are_not_set_up_yet_gets_the_objects(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(self::FILES . 'own-objects.php');
        new LdapServer(clone $options);

        $server = new LdapServer(clone $options);

        self::assertInstanceOf(
            RecordingLogger::class,
            $server->getOptions()->getLogger(),
        );
    }

    public function test_a_missing_setup_file_is_refused_when_it_is_set(): void
    {
        $options = TestServerOptions::defaults();

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('is missing or not readable');

        $options->setSetupFile(self::FILES . 'missing.php');
    }

    public function test_a_setup_file_that_returns_no_function_is_refused(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(self::FILES . 'no-function.php');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must return a function');

        new LdapServer($options);
    }
}
