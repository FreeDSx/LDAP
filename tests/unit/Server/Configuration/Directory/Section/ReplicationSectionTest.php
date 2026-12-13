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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Section;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ReplicationSectionTest extends TestCase
{
    private ReplicationSection $subject;

    protected function setUp(): void
    {
        $this->subject = new ReplicationSection();
    }

    public function test_it_is_held_in_the_shared_configuration(): void
    {
        self::assertSame(
            ConfigDn::Replication->value,
            $this->subject->dn()->toString(),
        );
    }

    public function test_its_settings_are_every_attribute_it_holds(): void
    {
        self::assertSame(
            [
                'freeDSxReplicationConfidentiality',
                'freeDSxReplicationPollInterval',
                'freeDSxReplicationForwardInterval',
                'freeDSxReplicationRetentionRecords',
                'freeDSxReplicationRetentionAge',
            ],
            $this->subject->settings(),
        );
    }

    public function test_the_seed_of_a_server_with_no_replication_role_holds_the_defaults(): void
    {
        self::assertSame(
            [
                'freeDSxReplicationConfidentiality' => ['TRUE'],
                'freeDSxReplicationPollInterval' => ['1000'],
                'freeDSxReplicationForwardInterval' => ['5000'],
                'freeDSxReplicationRetentionRecords' => ['0'],
                'freeDSxReplicationRetentionAge' => ['0'],
            ],
            self::settingsHeldBy($this->subject->seed(TestServerOptions::defaults())),
        );
    }

    public function test_the_seed_of_a_provider_holds_its_configured_settings(): void
    {
        $options = TestServerOptions::provider()->setChangeJournalConfig(new ChangeJournalConfig(new RetentionPolicy(
            maxRecords: 100,
            maxAgeSeconds: 3600,
        )));
        $options->getReplicationConfig()
            ->getProvider()
            ?->setPollInterval(0.05)
            ->setRequireConfidentiality(false);

        self::assertSame(
            [
                'freeDSxReplicationConfidentiality' => ['FALSE'],
                'freeDSxReplicationPollInterval' => ['50'],
                'freeDSxReplicationForwardInterval' => ['5000'],
                'freeDSxReplicationRetentionRecords' => ['100'],
                'freeDSxReplicationRetentionAge' => ['3600'],
            ],
            self::settingsHeldBy($this->subject->seed($options)),
        );
    }

    public function test_the_seed_of_a_replica_holds_its_configured_forward_interval(): void
    {
        $options = TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole());
        $options->getConsumerConfig()?->setForwardInterval(0.25);

        self::assertSame(
            ['250'],
            $this->subject->seed($options)->get('freeDSxReplicationForwardInterval')?->getValues(),
        );
    }

    public function test_applying_an_entry_to_a_provider_serves_its_settings(): void
    {
        $options = TestServerOptions::provider();

        $this->subject->applyTo(
            $options,
            $this->replicationEntry([
                'freeDSxReplicationConfidentiality' => ['false'],
                'freeDSxReplicationPollInterval' => ['250'],
                'freeDSxReplicationRetentionRecords' => ['10'],
                'freeDSxReplicationRetentionAge' => ['0'],
            ]),
        );

        $provider = $options->getReplicationConfig()->getProvider();
        self::assertSame(
            [
                false,
                0.25,
                10,
                null,
            ],
            [
                $provider?->isRequireConfidentiality(),
                $provider?->getPollInterval(),
                $options->getChangeJournalConfig()?->retention->maxRecords,
                $options->getChangeJournalConfig()?->retention->maxAgeSeconds,
            ],
        );
    }

    public function test_applying_an_entry_to_a_replica_serves_its_forward_interval(): void
    {
        $options = TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole());

        $this->subject->applyTo(
            $options,
            $this->replicationEntry(['freeDSxReplicationForwardInterval' => ['1500']]),
        );

        self::assertSame(
            1.5,
            $options->getConsumerConfig()?->getForwardInterval(),
        );
    }

    public function test_applying_an_entry_keeps_the_configured_audit_sink(): void
    {
        $journal = new ChangeJournalConfig();
        $options = TestServerOptions::provider()->setChangeJournalConfig($journal);

        $this->subject->applyTo(
            $options,
            $this->replicationEntry(['freeDSxReplicationRetentionRecords' => ['10']]),
        );

        self::assertSame(
            $journal->auditSink,
            $options->getChangeJournalConfig()?->auditSink,
        );
    }

    public function test_a_setting_the_entry_does_not_hold_takes_its_default_rather_than_the_configured_value(): void
    {
        $options = TestServerOptions::provider();
        $options->getReplicationConfig()
            ->getProvider()
            ?->setPollInterval(0.05)
            ->setRequireConfidentiality(false);

        $this->subject->applyTo(
            $options,
            $this->replicationEntry([]),
        );

        $provider = $options->getReplicationConfig()->getProvider();
        self::assertSame(
            [
                true,
                1.0,
            ],
            [
                $provider?->isRequireConfidentiality(),
                $provider?->getPollInterval(),
            ],
        );
    }

    /**
     * @param array<string, list<string>> $settings
     */
    #[DataProvider('refusedValueProvider')]
    public function test_a_value_the_setting_does_not_accept_is_refused_naming_the_attribute(
        array $settings,
        string $attribute,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($attribute);

        $this->subject->assertValid($this->replicationEntry($settings));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, string}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'a confidentiality that is not a boolean' => [
            ['freeDSxReplicationConfidentiality' => ['yes']],
            'freeDSxReplicationConfidentiality',
        ];
        yield 'a poll interval of zero' => [
            ['freeDSxReplicationPollInterval' => ['0']],
            'freeDSxReplicationPollInterval',
        ];
        yield 'a forward interval that is not a number' => [
            ['freeDSxReplicationForwardInterval' => ['soon']],
            'freeDSxReplicationForwardInterval',
        ];
        yield 'a negative record limit' => [
            ['freeDSxReplicationRetentionRecords' => ['-1']],
            'freeDSxReplicationRetentionRecords',
        ];
        yield 'an age limit that is not a number' => [
            ['freeDSxReplicationRetentionAge' => ['forever']],
            'freeDSxReplicationRetentionAge',
        ];
    }

    public function test_an_entry_holding_only_accepted_values_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->replicationEntry([
            'freeDSxReplicationConfidentiality' => ['TRUE'],
            'freeDSxReplicationPollInterval' => ['1'],
            'freeDSxReplicationForwardInterval' => ['1'],
            'freeDSxReplicationRetentionRecords' => ['0'],
            'freeDSxReplicationRetentionAge' => ['0'],
        ]));
    }

    /**
     * @return array<array<string>>
     */
    private static function settingsHeldBy(Entry $entry): array
    {
        return array_diff_key(
            $entry->toArray(),
            array_flip(['objectClass', 'cn']),
        );
    }

    /**
     * @param array<string, list<string>> $settings
     */
    private function replicationEntry(array $settings): Entry
    {
        return Entry::fromArray(
            ConfigDn::Replication->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxReplication'],
                'cn' => ['replication'],
                ...$settings,
            ],
        );
    }
}
