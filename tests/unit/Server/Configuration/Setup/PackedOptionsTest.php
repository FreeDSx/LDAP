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

use ArgumentCountError;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Configuration\Setup\PackedOptions;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function get_class_methods;
use function is_object;
use function preg_grep;
use function preg_replace;
use function spl_object_id;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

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
            PackedOptions::unpack((new PackedOptions($options))->toText()),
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
            PackedOptions::unpack((new PackedOptions($options))->toText()),
        );
    }

    public function test_every_setting_that_holds_an_own_object_is_named(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(__DIR__ . '/../../../../resources/setup/own-objects.php');
        $options->runSetupFile();

        self::assertSame(
            [
                'changeJournalConfig.auditSink (CapturingAuditSink)',
                'configReloader (OwnConfigReloader)',
                'initialSettings.schemas.own (FixedSchemaSource)',
                'logger (RecordingLogger)',
                'onServerReady (Closure)',
            ],
            preg_replace(
                '/\(.+\\\\/',
                '(',
                (new PackedOptions($options))->ownObjects,
            ),
        );
    }

    public function test_settings_changed_after_the_setup_file_ran_are_named(): void
    {
        $options = TestServerOptions::defaults()->setSetupFile(__DIR__ . '/../../../../resources/setup/own-objects.php');
        $subject = new PackedOptions($options);
        $options->runSetupFile();
        $subject->settle($options);
        $unchanged = $subject->changedIn($options);

        $options->setLogger(new RecordingLogger());
        $options->setEventLogPolicy(EventLogPolicy::all());
        $options->getNetworkConfig()->setMaxConnections(7);

        self::assertSame(
            [[], ['networkConfig.maxConnections', 'logger', 'eventLogPolicy']],
            [$unchanged, $subject->changedIn($options)],
        );
    }

    public function test_an_array_that_gains_or_loses_parts_is_named_once(): void
    {
        $options = TestServerOptions::defaults()->setEventLogPolicy(EventLogPolicy::all());
        $subject = new PackedOptions($options);
        $subject->settle($options);

        $options->setEventLogPolicy(EventLogPolicy::none());

        self::assertSame(
            ['eventLogPolicy.enabled'],
            $subject->changedIn($options),
        );
    }

    public function test_a_change_between_two_servers_without_a_setup_file_reaches_the_second(): void
    {
        $options = TestServerOptions::defaults();
        $options->runSetupFile();
        $options->getPackedOptions();

        $options->setDseVendorName('Example');
        $options->runSetupFile();

        self::assertSame(
            [],
            $options
                ->getPackedOptions()
                ->changedIn($options),
        );
    }

    #[DataProvider('readOptionsProvider')]
    public function test_reading_the_options_does_not_change_them(ServerOptions|ProxyOptions $options): void
    {
        $subject = new PackedOptions($options);
        $subject->settle($options);

        self::readEveryGetterOf($options);

        self::assertSame(
            [],
            $subject->changedIn($options),
        );
    }

    /**
     * @return array<string, array{ServerOptions|ProxyOptions}>
     */
    public static function readOptionsProvider(): array
    {
        return [
            'provider' => [TestServerOptions::provider()],
            'replica' => [TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole())],
            'proxy' => [new ProxyOptions(new ProxyServerOptions())],
        ];
    }

    public function test_a_dn_that_has_been_parsed_is_no_change(): void
    {
        $options = TestServerOptions::defaults();
        $subject = new PackedOptions($options);
        $subject->settle($options);

        $options->getDatabaseConfig()->getNamingContexts()[0]->getRdn();

        self::assertSame(
            [],
            $subject->changedIn($options),
        );
    }

    public function test_an_audit_file_that_has_been_written_to_is_no_change(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'audit-test-',
        );
        self::assertIsString($path);
        $file = AppendOnlyFile::fromPath($path);
        $options = TestServerOptions::defaults()
            ->setChangeJournalConfig(new ChangeJournalConfig(new JsonLinesAuditSink($file)));
        $subject = new PackedOptions($options);
        $subject->settle($options);

        $file->append("first\n");
        $changed = $subject->changedIn($options);
        @unlink($path);

        self::assertSame(
            [],
            $changed,
        );
    }

    /**
     * @param array<int, true> $read
     */
    private static function readEveryGetterOf(
        object $options,
        array &$read = [],
    ): void {
        $read[spl_object_id($options)] = true;
        $getters = preg_grep(
            '/^(get|is)[A-Z]/',
            get_class_methods($options),
        );

        foreach ($getters ?: [] as $getter) {
            try {
                $value = $options->{$getter}();
            } catch (ArgumentCountError) {
                continue;
            }
            if (is_object($value) && !isset($read[spl_object_id($value)])) {
                self::readEveryGetterOf(
                    $value,
                    $read,
                );
            }
        }
    }
}
