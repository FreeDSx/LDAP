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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicyInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class DefaultPolicyInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->logger = new RecordingLogger();
    }

    public function test_the_first_start_stores_the_configured_policy_as_the_default(): void
    {
        $this->start(self::requiring(9));

        self::assertSame(
            [9, ConfigDn::DefaultPasswordPolicy->value],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_start_without_a_policy_stores_none(): void
    {
        $this->start(null);

        self::assertSame(
            [null, null],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_policy_configured_after_starting_without_one_is_stored(): void
    {
        $this->start(null);

        $this->start(PasswordPolicy::standard());

        self::assertSame(
            [12, ConfigDn::DefaultPasswordPolicy->value],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_later_start_keeps_the_policy_the_directory_holds(): void
    {
        $this->start(self::requiring(9));

        $this->start(self::requiring(10));

        self::assertSame(
            9,
            $this->storedMinLength(),
        );
    }

    public function test_a_default_the_manager_cleared_and_deleted_stays_gone_on_a_later_start(): void
    {
        $this->start(PasswordPolicy::standard());
        $this->storage->store($this->settings()->reset(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY));
        $this->storage->remove(ConfigDn::DefaultPasswordPolicy->dn()->normalize());

        $this->start(PasswordPolicy::standard());

        self::assertSame(
            [null, null],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_policy_already_stored_under_the_default_name_is_kept_and_named(): void
    {
        $this->storage->store(EntryFixture::withUuid(PolicyEntry::build(
            ConfigDn::DefaultPasswordPolicy,
            self::requiring(9),
        )));

        $this->start(PasswordPolicy::standard());

        self::assertSame(
            [9, ConfigDn::DefaultPasswordPolicy->value],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_configured_policy_the_directory_does_not_serve_is_reported_with_what_differs(): void
    {
        $this->start(self::requiring(9));

        $this->start(self::requiring(10));

        self::assertSame(
            [ConfigDn::DefaultPasswordPolicy->value => ['pwdMinLength']],
            $this->overridden(),
        );
    }

    public function test_the_policy_the_directory_serves_is_not_reported(): void
    {
        $this->start(self::requiring(9));

        $this->start(self::requiring(9));

        self::assertSame(
            [],
            $this->overridden(),
        );
    }

    public function test_the_standard_policy_is_never_reported(): void
    {
        $this->start(self::requiring(9));

        $this->start(PasswordPolicy::standard());

        self::assertSame(
            [],
            $this->overridden(),
        );
    }

    public function test_configuring_no_policy_is_reported_while_the_directory_serves_one(): void
    {
        $this->start(PasswordPolicy::standard());

        $this->start(null);

        self::assertSame(
            [ConfigDn::Password->value => [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY]],
            $this->overridden(),
        );
    }

    /**
     * @param array<string, list<string>> $reported
     */
    #[DataProvider('policyAfterTheDefaultWasClearedProvider')]
    public function test_a_policy_is_reported_after_the_manager_cleared_the_default_only_when_not_the_standard_one(
        PasswordPolicy $configured,
        array $reported,
    ): void {
        $this->start(PasswordPolicy::standard());
        $this->storage->store($this->settings()->reset(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY));

        $this->start($configured);

        self::assertSame(
            $reported,
            $this->overridden(),
        );
    }

    /**
     * @return iterable<string, array{PasswordPolicy, array<string, list<string>>}>
     */
    public static function policyAfterTheDefaultWasClearedProvider(): iterable
    {
        yield 'the standard one' => [
            PasswordPolicy::standard(),
            [],
        ];
        yield 'another one' => [
            self::requiring(10),
            [ConfigDn::Password->value => [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY]],
        ];
    }

    public function test_configuring_no_policy_is_not_reported_once_the_manager_cleared_the_default(): void
    {
        $this->start(PasswordPolicy::standard());
        $this->storage->store($this->settings()->reset(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY));

        $this->start(null);

        self::assertSame(
            [],
            $this->overridden(),
        );
    }

    #[DataProvider('unreadableDefaultProvider')]
    public function test_a_default_that_cannot_be_read_is_logged_whatever_is_configured(
        string $default,
        ?PasswordPolicy $configured,
        string $reported,
    ): void {
        $this->start(PasswordPolicy::standard());
        $this->storage->store($this->settings()->set(
            PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY,
            $default,
        ));

        $this->start($configured);

        self::assertSame(
            [[EventContext::POLICY_DN => $reported]],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyUnreadable,
                EventContext::TARGET,
            ),
        );
    }

    /**
     * @return iterable<string, array{string, ?PasswordPolicy, string}>
     */
    public static function unreadableDefaultProvider(): iterable
    {
        $missing = 'cn=missing,' . ConfigDn::PasswordPolicies->value;

        yield 'missing, under the standard policy' => [
            $missing,
            PasswordPolicy::standard(),
            $missing,
        ];
        yield 'missing, under another policy' => [
            $missing,
            self::requiring(9),
            $missing,
        ];
        yield 'missing, under none' => [
            $missing,
            null,
            $missing,
        ];
        yield 'outside the shared policies' => [
            'cn=policy,dc=foo,dc=bar',
            self::requiring(9),
            ConfigDn::Password->value,
        ];
    }

    public function test_a_policy_that_could_not_be_read_back_is_refused_before_it_is_stored(): void
    {
        try {
            $this->start(new PasswordPolicy(pwdAttribute: ''));
            self::fail('The policy should have been refused.');
        } catch (InvalidArgumentException) {
            self::assertNull($this->storage->find(ConfigDn::DefaultPasswordPolicy->dn()->normalize()));
        }
    }

    public function test_a_policy_that_could_not_be_read_back_is_refused_while_the_directory_serves_another(): void
    {
        $this->start(PasswordPolicy::standard());

        $this->expectException(InvalidArgumentException::class);

        $this->start(new PasswordPolicy(pwdAttribute: ''));
    }

    /**
     * @param int<0, max> $minLength
     */
    private static function requiring(int $minLength): PasswordPolicy
    {
        return PasswordPolicy::standard(quality: new PasswordQualityRules(minLength: $minLength));
    }

    private function start(?PasswordPolicy $configured): void
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()->setPasswordPolicy($configured);
        $writes = new ConfigEntryWriter(
            $this->storage,
            $this->storage,
            $this->storage,
            new UnlockedRows($this->storage),
        );
        $events = new EventLogger(
            $this->logger,
            $options->getEventLogPolicy(),
        );
        $backend = $this->createStub(ReadBackendInterface::class);
        $backend->method('get')
            ->willReturnCallback(fn(Dn $dn): ?Entry => $this->storage->find($dn->normalize()));

        (new DefaultPolicyInitializer(
            $writes,
            $this->storage,
            $configured,
            new DefaultPolicySource($backend),
            $events,
        ))->initialize();
        (new SeededEntryInitializer(
            $writes,
            $this->storage,
            [new SectionSeededEntry(new PasswordSection())],
            $options,
            $events,
        ))->initialize();
    }

    private function storedMinLength(): ?int
    {
        $stored = $this->storage->find(ConfigDn::DefaultPasswordPolicy->dn()->normalize());

        return $stored === null
            ? null
            : PolicyEntry::read($stored)->quality->minLength;
    }

    private function storedDefault(): ?string
    {
        return $this->settings()
            ->get(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY)
            ?->firstValue();
    }

    private function settings(): Entry
    {
        return $this->storage->find(ConfigDn::Password->dn()->normalize())
            ?? throw new RuntimeException('The password settings are not stored.');
    }

    /**
     * @return array<mixed> The settings reported, by the entry they were reported of.
     */
    private function overridden(): array
    {
        return array_column(
            [
                ...array_map(
                    null,
                    $this->logger->valuesOf(
                        ServerEvent::ConfigOverridden,
                        EventContext::DN,
                    ),
                    $this->logger->valuesOf(
                        ServerEvent::ConfigOverridden,
                        EventContext::SETTINGS,
                    ),
                ),
            ],
            1,
            0,
        );
    }
}
