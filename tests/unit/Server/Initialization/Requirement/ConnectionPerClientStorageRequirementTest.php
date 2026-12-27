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
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\Requirement\ConnectionPerClientStorageRequirement;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ConnectionPerClientStorageRequirementTest extends TestCase
{
    private ServerOptions $options;

    private ConnectionPerClientStorageRequirement $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::sqlite();
        $this->subject = new ConnectionPerClientStorageRequirement($this->options);
    }

    /**
     * @return array<string, array{RunnerConfig, string}>
     */
    public static function runnerProvider(): array
    {
        return [
            'swoole' => [RunnerConfig::forSwoole(1), 'The Swoole runner opens a connection for each client'],
            'fiber' => [RunnerConfig::forFiber(), 'The Fiber runner opens a connection for each client'],
        ];
    }

    #[DataProvider('runnerProvider')]
    public function test_an_in_memory_sqlite_database_is_refused_naming_the_runner(
        RunnerConfig $runner,
        string $expectedMessage,
    ): void {
        $this->options->setRunnerConfig($runner);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($expectedMessage);

        $this->subject->assertMet();
    }

    public function test_a_sqlite_file_is_met(): void
    {
        $this->options->getDatabaseConfig()->setStorageConfig(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));

        $this->expectNotToPerformAssertions();

        $this->subject->assertMet();
    }

    public function test_in_memory_storage_is_met(): void
    {
        $this->options->getDatabaseConfig()->setStorageConfig(new InMemoryStorageConfig());

        $this->expectNotToPerformAssertions();

        $this->subject->assertMet();
    }
}
